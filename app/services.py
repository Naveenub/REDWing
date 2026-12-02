from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.domain import audit
from app.domain.authz import allowed, required_approvals
from app.domain.enums import ActionLevel, ActionStatus, FindingKind, Role, Severity, Stage
from app.domain.evidence import canonicalize, sha256_hex
from app.domain.executors import DryRunAdapter, ExecutorAdapter
from app.domain.lifecycle import ANALYST_STAGES, CLOSURE_CHECKS, can_transition
from app.domain.severity import SeverityCriteria, SeverityInputs, compute, reassess
from app.models import (
    ActionRequest, ApprovalRecord, Evidence, Finding, Incident, IncidentTransition, User, aware, now,
)


class Forbidden(Exception): ...
class NotFound(Exception): ...
class Conflict(Exception): ...
class Invalid(Exception): ...


def _deny(session: Session, actor: User, action: str, entity_type: str, entity_id, reason: str):
    audit.record(session, actor.org_id, actor.id, "authz.denied", entity_type, entity_id,
                 {"attempted": action, "reason": reason})
    session.commit()
    raise Forbidden(reason)


def _require(session: Session, actor: User, permission: str, entity_type="system", entity_id="-"):
    if not allowed(Role(actor.role), permission):
        _deny(session, actor, permission, entity_type, entity_id, f"role {actor.role} lacks {permission}")


def get_incident(session: Session, actor: User, incident_id: uuid.UUID) -> Incident:
    """Tenant isolation: foreign-org rows are indistinguishable from missing rows."""
    inc = session.scalars(
        select(Incident).where(Incident.id == incident_id, Incident.org_id == actor.org_id)
    ).first()
    if not inc:
        raise NotFound("incident not found")
    return inc


def create_incident(session: Session, actor: User, title: str, category: str, synthetic: bool = False) -> Incident:
    _require(session, actor, "incident.create")
    inc = Incident(org_id=actor.org_id, title=title, category=category, is_synthetic=synthetic)
    session.add(inc)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "incident.created", "incident", inc.id,
                 {"title": title, "category": category, "synthetic": synthetic})
    session.commit()
    return inc


def assign_commander(session: Session, actor: User, incident_id: uuid.UUID, commander_id: uuid.UUID) -> Incident:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "incident.assign_commander", "incident", inc.id)
    target = session.scalars(select(User).where(User.id == commander_id, User.org_id == actor.org_id)).first()
    if not target or Role(target.role) not in (Role.COMMANDER, Role.ADMIN):
        raise Invalid("commander must be an incident_commander in the same organization")
    if inc.commander_id and inc.commander_id != target.id and Role(actor.role) != Role.ADMIN:
        _deny(session, actor, "incident.assign_commander", "incident", inc.id,
              "command transfer requires an acknowledged handoff (admin may force-assign)")
    prev = inc.commander_id
    inc.commander_id = target.id
    audit.record(session, actor.org_id, actor.id, "incident.commander_assigned", "incident", inc.id,
                 {"previous": str(prev) if prev else None, "new": str(target.id)})
    session.commit()
    return inc


def assess_severity(session: Session, actor: User, incident_id: uuid.UUID, inputs: SeverityInputs,
                    override: Severity | None = None, reason: str = "",
                    criteria: SeverityCriteria | None = None) -> Incident:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "incident.severity", "incident", inc.id)
    computed, rationale = compute(inputs, criteria)
    prior = Severity(inc.severity) if inc.severity else None
    new = reassess(prior, computed)
    rationale = {**rationale, "computed": int(computed), "prior": int(prior) if prior else None}
    if override is not None:
        _require(session, actor, "incident.severity_override", "incident", inc.id)
        if not reason.strip():
            raise Invalid("severity override requires a reason")
        new = override
        rationale["override"] = {"by": str(actor.id), "to": int(override), "reason": reason}
    inc.severity, inc.severity_rationale = int(new), rationale
    audit.record(session, actor.org_id, actor.id, "incident.severity_set", "incident", inc.id,
                 {"severity": int(new), **rationale})
    session.commit()
    return inc


def transition(session: Session, actor: User, incident_id: uuid.UUID, to: Stage, reason: str = "") -> Incident:
    inc = get_incident(session, actor, incident_id)
    src = Stage(inc.stage)
    role = Role(actor.role)
    if role == Role.AGENT:
        _deny(session, actor, f"transition:{to.value}", "incident", inc.id, "agents cannot change lifecycle stage")
    if not can_transition(src, to):
        raise Conflict(f"invalid transition {src.value} -> {to.value}")
    if to in ANALYST_STAGES:
        _require(session, actor, "incident.create", "incident", inc.id)
    elif role != Role.ADMIN and actor.id != inc.commander_id:
        _deny(session, actor, f"transition:{to.value}", "incident", inc.id,
              "only the assigned incident commander (or admin) may advance this stage")
    if to == Stage.DISMISSED and not reason.strip():
        raise Invalid("dismissal requires a reason")
    if to == Stage.DECLARED and (inc.commander_id is None or inc.severity is None):
        raise Conflict("declaration requires an assigned commander and a severity assessment")
    if to == Stage.CONTAINING:
        ok = session.scalar(select(func.count()).select_from(ActionRequest).where(
            ActionRequest.incident_id == inc.id, ActionRequest.org_id == actor.org_id,
            ActionRequest.status.in_([ActionStatus.APPROVED.value, ActionStatus.EXECUTED.value])))
        if not ok:
            raise Conflict("containing requires at least one approved containment action")
    if to == Stage.CLOSED:
        missing = [k for k in CLOSURE_CHECKS if not inc.closure_checklist.get(k)]
        if missing:
            raise Conflict(f"closure checklist incomplete: {missing}")
        from app.remediation import closure_blockers  # local import: remediation depends on this module
        blockers = closure_blockers(session, inc)
        if blockers:
            raise Conflict(f"critical remediation actions lack an owner or deadline: {blockers}")
    session.add(IncidentTransition(org_id=actor.org_id, incident_id=inc.id, from_stage=src.value,
                                   to_stage=to.value, actor_id=actor.id, reason=reason))
    inc.stage = to.value
    audit.record(session, actor.org_id, actor.id, "incident.transition", "incident", inc.id,
                 {"from": src.value, "to": to.value, "reason": reason})
    session.commit()
    return inc


def set_closure_check(session: Session, actor: User, incident_id: uuid.UUID, key: str, value: bool) -> Incident:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "closure.check", "incident", inc.id)
    if key not in CLOSURE_CHECKS:
        raise Invalid(f"unknown closure check {key}")
    if key == "post_incident_inspection_done_or_justified" and value:
        from app.inspection import inspection_gate  # local import: inspection depends on this module
        problem = inspection_gate(session, inc)
        if problem:
            raise Conflict(problem)
    inc.closure_checklist = {**inc.closure_checklist, key: value}
    audit.record(session, actor.org_id, actor.id, "incident.closure_check", "incident", inc.id,
                 {"key": key, "value": value})
    session.commit()
    return inc


def add_evidence(session: Session, actor: User, incident_id: uuid.UUID, *, source_system: str,
                 source_event_id: str, event_type: str, affected_entity: str, event_ts: dt.datetime,
                 raw: dict, raw_ref: str, normalized: dict | None = None,
                 collection_method: str = "manual", confidence: float = 0.5,
                 synthetic: bool = False) -> Evidence:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "evidence.add", "incident", inc.id)
    canon = canonicalize(raw)
    ev = Evidence(org_id=actor.org_id, incident_id=inc.id, source_system=source_system,
                  source_event_id=source_event_id, event_type=event_type, affected_entity=affected_entity,
                  event_ts=event_ts, raw_ref=raw_ref, raw_canonical=canon, raw_sha256=sha256_hex(canon),
                  normalized=normalized or {}, collection_method=collection_method, confidence=confidence,
                  is_synthetic=synthetic, added_by=actor.id)
    session.add(ev)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "evidence.added", "evidence", ev.id,
                 {"sha256": ev.raw_sha256, "source": source_system, "synthetic": synthetic})
    session.commit()
    return ev


def verify_evidence(session: Session, actor: User, incident_id: uuid.UUID) -> dict:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "incident.read", "incident", inc.id)
    bad = [str(e.id) for e in session.scalars(
        select(Evidence).where(Evidence.incident_id == inc.id, Evidence.org_id == actor.org_id)
        .execution_options(populate_existing=True))  # re-read rows from the DB, never the identity map
        if sha256_hex(e.raw_canonical) != e.raw_sha256]
    total = session.scalar(select(func.count()).select_from(Evidence).where(
        Evidence.incident_id == inc.id, Evidence.org_id == actor.org_id))
    return {"ok": not bad, "checked": total, "mismatched_evidence_ids": bad}


def add_finding(session: Session, actor: User, incident_id: uuid.UUID, kind: FindingKind, statement: str,
                evidence_ids: list[uuid.UUID] | None = None, unknowns: list[str] | None = None) -> Finding:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "finding.add", "incident", inc.id)
    ids = evidence_ids or []
    rows = list(session.scalars(select(Evidence).where(
        Evidence.id.in_(ids), Evidence.incident_id == inc.id, Evidence.org_id == actor.org_id))) if ids else []
    if len(rows) != len(set(ids)):
        raise Invalid("finding references evidence that does not exist in this incident")
    if kind in (FindingKind.CONFIRMED, FindingKind.CORROBORATED) and not rows:
        raise Invalid(f"{kind.value} findings require supporting evidence")
    if kind == FindingKind.CORROBORATED and len({e.source_system for e in rows}) < 2:
        raise Invalid("corroborated findings require evidence from at least two distinct source systems")
    f = Finding(org_id=actor.org_id, incident_id=inc.id, kind=kind.value, statement=statement,
                evidence_ids=[str(i) for i in ids], unknowns=unknowns or [], author_id=actor.id)
    session.add(f)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "finding.added", "finding", f.id,
                 {"kind": kind.value, "evidence": f.evidence_ids})
    session.commit()
    return f


def request_action(session: Session, actor: User, incident_id: uuid.UUID, *, kind: str, level: ActionLevel,
                   params: dict, idempotency_key: str, rationale: str = "", rollback_plan: str = "") -> ActionRequest:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "action.request", "incident", inc.id)
    existing = session.scalars(select(ActionRequest).where(
        ActionRequest.org_id == actor.org_id, ActionRequest.idempotency_key == idempotency_key)).first()
    if existing:
        return existing  # idempotent replay
    if level == ActionLevel.HIGH_IMPACT and not rollback_plan.strip():
        raise Invalid("high-impact actions require a rollback plan")
    ttl = settings.l3_approval_ttl_minutes if level == ActionLevel.HIGH_IMPACT else settings.l2_approval_ttl_minutes
    needs = level >= ActionLevel.HUMAN_APPROVED
    a = ActionRequest(
        org_id=actor.org_id, incident_id=inc.id, kind=kind, level=int(level), params=params,
        rationale=rationale, rollback_plan=rollback_plan, requested_by=actor.id,
        status=(ActionStatus.PENDING_APPROVAL if needs else ActionStatus.PREPARED).value,
        idempotency_key=idempotency_key,
        expires_at=now() + dt.timedelta(minutes=ttl) if needs else None)
    session.add(a)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "action.requested", "action", a.id,
                 {"kind": kind, "level": int(level), "status": a.status})
    session.commit()
    return a


def _get_action(session: Session, actor: User, action_id: uuid.UUID) -> ActionRequest:
    a = session.scalars(select(ActionRequest).where(
        ActionRequest.id == action_id, ActionRequest.org_id == actor.org_id)).first()
    if not a:
        raise NotFound("action not found")
    return a


def _expire_if_needed(session: Session, a: ActionRequest) -> bool:
    if a.status in (ActionStatus.PENDING_APPROVAL.value, ActionStatus.APPROVED.value) \
            and a.expires_at and aware(a.expires_at) < now():
        a.status = ActionStatus.EXPIRED.value
        audit.record(session, a.org_id, None, "action.expired", "action", a.id, {})
        session.commit()
        return True
    return a.status == ActionStatus.EXPIRED.value


def approve_action(session: Session, actor: User, action_id: uuid.UUID, approve: bool = True,
                   comment: str = "") -> ActionRequest:
    a = _get_action(session, actor, action_id)
    _require(session, actor, "action.approve", "action", a.id)
    if _expire_if_needed(session, a):
        raise Conflict("approval window expired; request a new action")
    if a.status != ActionStatus.PENDING_APPROVAL.value:
        raise Conflict(f"action is {a.status}, not pending approval")
    if actor.id == a.requested_by:
        _deny(session, actor, "action.approve", "action", a.id, "requester cannot approve their own action")
    if a.level == ActionLevel.HIGH_IMPACT and not allowed(Role(actor.role), "action.approve_l3"):
        _deny(session, actor, "action.approve_l3", "action", a.id,
              f"role {actor.role} cannot approve high-impact actions")
    if session.scalars(select(ApprovalRecord).where(
            ApprovalRecord.action_id == a.id, ApprovalRecord.approver_id == actor.id)).first():
        raise Conflict("approver already recorded a decision on this action")
    session.add(ApprovalRecord(org_id=actor.org_id, action_id=a.id, approver_id=actor.id,
                               approved=approve, comment=comment))
    session.flush()
    if not approve:
        a.status = ActionStatus.REJECTED.value
    else:
        n = session.scalar(select(func.count()).select_from(ApprovalRecord).where(
            ApprovalRecord.action_id == a.id, ApprovalRecord.approved.is_(True)))
        if n >= required_approvals(ActionLevel(a.level)):
            a.status = ActionStatus.APPROVED.value
    audit.record(session, actor.org_id, actor.id, "action.approval", "action", a.id,
                 {"approved": approve, "status": a.status, "comment": comment})
    session.commit()
    return a


def execute_action(session: Session, actor: User, action_id: uuid.UUID,
                   adapter: ExecutorAdapter | None = None) -> ActionRequest:
    a = _get_action(session, actor, action_id)
    _require(session, actor, "action.execute", "action", a.id)
    if a.status == ActionStatus.EXECUTED.value:
        return a  # idempotent
    if _expire_if_needed(session, a):
        raise Conflict("approval window expired; request a new action")
    if a.level < ActionLevel.HUMAN_APPROVED or a.status != ActionStatus.APPROVED.value:
        _deny(session, actor, "action.execute", "action", a.id, f"action is {a.status}; execution not authorized")
    result = (adapter or DryRunAdapter()).execute(a)
    a.status, a.executed_at, a.execution_result = ActionStatus.EXECUTED.value, now(), result
    audit.record(session, actor.org_id, actor.id, "action.executed", "action", a.id,
                 {"result": result, "post_execution_verification": "PLANNED"})
    session.commit()
    return a
