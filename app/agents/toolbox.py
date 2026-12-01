"""Explicit tool permission boundary. Agents get a short allowlist; approve/execute/transition do not exist here."""
from __future__ import annotations

import hashlib
import json
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import services as svc
from app.domain import audit
from app.domain.enums import ActionLevel, FindingKind
from app.models import Evidence, Finding, User

# Level is fixed by this table, never by agent output. Level 3 is not available to agents at all.
AGENT_ACTIONS: dict[str, ActionLevel] = {
    "revoke_sessions": ActionLevel.HUMAN_APPROVED,
    "disable_account": ActionLevel.HUMAN_APPROVED,
    "isolate_endpoint": ActionLevel.HUMAN_APPROVED,
    "block_indicator": ActionLevel.HUMAN_APPROVED,
    "rotate_credentials": ActionLevel.HUMAN_APPROVED,
    "prepare_containment_plan": ActionLevel.PREPARE,
    "draft_access_revocation": ActionLevel.PREPARE,
}
AGENT_FINDING_KINDS = {FindingKind.HYPOTHESIS, FindingKind.CORROBORATED, FindingKind.UNKNOWN, FindingKind.CONTRADICTORY}

ALLOWLIST: dict[str, set[str]] = {
    "command": {"read_incident", "read_evidence", "read_findings"},
    "threat_investigation": {"read_incident", "read_evidence", "read_findings", "propose_finding"},
    "containment_advisor": {"read_incident", "read_evidence", "read_findings", "propose_action"},
}


class ToolDenied(Exception): ...


class ToolBox:
    def __init__(self, session: Session, agent_user: User):
        self.s, self.u = session, agent_user

    def _deny(self, agent: str, tool: str, reason: str, incident_id=None):
        audit.record(self.s, self.u.org_id, self.u.id, "agent.tool_denied", "agent", agent,
                     {"tool": tool, "reason": reason, "incident": str(incident_id) if incident_id else None})
        self.s.commit()
        raise ToolDenied(reason)

    def call(self, agent: str, tool: str, incident_id: uuid.UUID, **kw):
        if tool not in ALLOWLIST.get(agent, set()):
            self._deny(agent, tool, f"agent {agent} may not use tool {tool}", incident_id)
        return getattr(self, f"_t_{tool}")(agent, incident_id, **kw)

    # --- read-only (level 0)
    def _t_read_incident(self, agent, iid):
        return svc.get_incident(self.s, self.u, iid)

    def _t_read_evidence(self, agent, iid):
        svc.get_incident(self.s, self.u, iid)
        return list(self.s.scalars(select(Evidence).where(Evidence.incident_id == iid,
                                                          Evidence.org_id == self.u.org_id).order_by(Evidence.event_ts)))

    def _t_read_findings(self, agent, iid):
        svc.get_incident(self.s, self.u, iid)
        return list(self.s.scalars(select(Finding).where(Finding.incident_id == iid, Finding.org_id == self.u.org_id)))

    # --- proposals (never approvals, never execution)
    def _t_propose_finding(self, agent, iid, *, kind: FindingKind, statement, evidence_ids, unknowns):
        if kind not in AGENT_FINDING_KINDS:
            self._deny(agent, "propose_finding", f"agents may not assert {kind.value} findings; humans confirm", iid)
        return svc.add_finding(self.s, self.u, iid, kind, statement, evidence_ids, unknowns)

    def _t_propose_action(self, agent, iid, *, kind: str, params: dict, rationale: str, rollback_plan: str = ""):
        level = AGENT_ACTIONS.get(kind)
        if level is None:
            self._deny(agent, "propose_action", f"action kind {kind!r} is not available to agents", iid)
        key = hashlib.sha256(json.dumps([str(iid), kind, params], sort_keys=True).encode()).hexdigest()
        return svc.request_action(self.s, self.u, iid, kind=kind, level=level, params=params,
                                  idempotency_key=f"agent:{key}", rationale=rationale, rollback_plan=rollback_plan)

PARAM_KEYS: dict[str, set[str]] = {
    "revoke_sessions": {"user"}, "disable_account": {"user"}, "isolate_endpoint": {"host"},
    "block_indicator": {"indicator"}, "rotate_credentials": {"key_id"},
    "prepare_containment_plan": {"scope"}, "draft_access_revocation": {"user"},
}
