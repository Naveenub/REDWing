"""Root cause analysis (section 25.5). Structured, evidence-bound, versioned. Correlation is never recorded as cause."""
from __future__ import annotations

import re
import uuid
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.domain import audit
from app.domain.enums import Role
from app.domain.inspection_catalog import TACTICS
from app.models import Evidence, RootCauseAnalysis, User, aware, now
from app.services import Conflict, Invalid, NotFound, _deny, _require, get_incident

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
PRIVILEGED = (Role.COMMANDER, Role.ADMIN)


class CauseKind(str, Enum):
    ROOT_CAUSE = "root_cause"
    CONTRIBUTING = "contributing_factor"
    TRIGGER = "triggering_event"
    DETECTION_GAP = "detection_gap"
    RESPONSE_GAP = "response_gap"
    UNCONFIRMED = "unconfirmed"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Cause(Strict):
    kind: CauseKind
    statement: str = Field(min_length=5)
    evidence_ids: list[uuid.UUID] = []
    causal_basis: Literal["direct_evidence", "corroborated_sequence", "analyst_judgment", "correlation_only"]
    mitre_techniques: list[str] = []
    control: str | None = None  # control that failed (control failure analysis)
    unknowns: list[str] = []
    alternatives: list[str] = []  # competing explanations preserved
    theme: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9:_-]{2,60}$")  # recurrence key across incidents


class WhyStep(Strict):
    why: str = Field(min_length=3)
    because: str = Field(min_length=3)
    evidence_ids: list[uuid.UUID] = []
    speculative: bool = False


class FiveWhys(Strict):
    cause_index: int
    steps: list[WhyStep]


class ChainStep(Strict):
    phase: str
    statement: str = Field(min_length=5)
    evidence_ids: list[uuid.UUID] = Field(min_length=1)
    mitre_techniques: list[str] = []


def get_rca(session: Session, actor: User, rca_id: uuid.UUID) -> RootCauseAnalysis:
    r = session.scalars(select(RootCauseAnalysis).where(RootCauseAnalysis.id == rca_id,
                                                        RootCauseAnalysis.org_id == actor.org_id)).first()
    if not r:
        raise NotFound("root cause analysis not found")
    return r


def create_rca(session: Session, actor: User, incident_id: uuid.UUID, summary: str = "") -> RootCauseAnalysis:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "rca.write", "incident", inc.id)
    if session.scalars(select(RootCauseAnalysis.id).where(RootCauseAnalysis.incident_id == inc.id,
                                                          RootCauseAnalysis.org_id == actor.org_id)).first():
        raise Conflict("an analysis already exists; revise it instead")
    r = RootCauseAnalysis(org_id=actor.org_id, incident_id=inc.id, author_id=actor.id, summary=summary)
    session.add(r)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "rca.created", "rca", r.id, {"version": 1})
    session.commit()
    return r


def _evidence_map(session: Session, actor: User, incident_id: uuid.UUID, ids: set[uuid.UUID]) -> dict:
    rows = {e.id: e for e in session.scalars(select(Evidence).where(
        Evidence.id.in_(ids), Evidence.incident_id == incident_id, Evidence.org_id == actor.org_id))} if ids else {}
    if len(rows) != len(ids):
        raise Invalid("references evidence that does not exist in this incident")
    return rows


def _techniques(ts: list[str], has_evidence: bool, where: str):
    if ts and not has_evidence:
        raise Invalid(f"{where}: MITRE techniques may only be attached to evidence-backed items")
    if any(not TECHNIQUE.match(t) for t in ts):
        raise Invalid(f"{where}: technique ids must look like T1078 or T1078.004")


def set_content(session: Session, actor: User, rca_id: uuid.UUID, *, causes: list[dict], five_whys: list[dict] | None = None,
                attack_chain: list[dict] | None = None, summary: str | None = None) -> RootCauseAnalysis:
    r = get_rca(session, actor, rca_id)
    _require(session, actor, "rca.write", "rca", r.id)
    if actor.id != r.author_id and Role(actor.role) not in PRIVILEGED:
        _deny(session, actor, "rca.write", "rca", r.id, "only the author, commander or admin may edit")
    if r.status != "draft":
        raise Conflict(f"analysis is {r.status}; revise it to make changes")
    try:
        cs = [Cause.model_validate(c) for c in causes]
        fw = [FiveWhys.model_validate(x) for x in (five_whys or [])]
        ch = [ChainStep.model_validate(x) for x in (attack_chain or [])]
    except ValidationError as e:
        raise Invalid(f"invalid structure: {e.errors()[0]['loc']} {e.errors()[0]['msg']}")
    needed = {i for c in cs for i in c.evidence_ids} | {i for f in fw for s in f.steps for i in s.evidence_ids} \
        | {i for s in ch for i in s.evidence_ids}
    ev = _evidence_map(session, actor, r.incident_id, needed)
    for n, c in enumerate(cs):
        w = f"cause[{n}]"
        if c.kind == CauseKind.ROOT_CAUSE:
            if c.causal_basis in ("analyst_judgment", "correlation_only"):
                raise Invalid(f"{w}: correlation or judgment is not causation; record it as 'unconfirmed'")
            if not c.evidence_ids:
                raise Invalid(f"{w}: a root cause must cite evidence")
            if c.causal_basis == "corroborated_sequence" and len({ev[i].source_system for i in c.evidence_ids}) < 2:
                raise Invalid(f"{w}: corroborated_sequence needs evidence from at least two source systems")
        elif c.kind == CauseKind.UNCONFIRMED:
            if not c.unknowns:
                raise Invalid(f"{w}: unconfirmed explanations must state what is unknown")
        else:
            if not c.evidence_ids:
                raise Invalid(f"{w}: {c.kind.value} must cite evidence")
            if c.causal_basis == "correlation_only":
                raise Invalid(f"{w}: correlation_only items belong under 'unconfirmed'")
        _techniques(c.mitre_techniques, bool(c.evidence_ids), w)
    for k, f in enumerate(fw):
        if not (0 <= f.cause_index < len(cs)) or cs[f.cause_index].kind not in (CauseKind.ROOT_CAUSE, CauseKind.CONTRIBUTING):
            raise Invalid(f"five_whys[{k}]: cause_index must point at a root_cause or contributing_factor")
        if not (3 <= len(f.steps) <= 7):
            raise Invalid(f"five_whys[{k}]: use between 3 and 7 steps")
        for j, s in enumerate(f.steps):
            if not s.evidence_ids and not s.speculative:
                raise Invalid(f"five_whys[{k}].steps[{j}]: cite evidence or mark the step speculative")
    for k, s in enumerate(ch):
        if s.phase not in TACTICS:
            raise Invalid(f"attack_chain[{k}]: phase must be one of {TACTICS}")
        _techniques(s.mitre_techniques, True, f"attack_chain[{k}]")
    r.causes, r.five_whys, r.attack_chain = ([c.model_dump(mode="json") for c in cs], [f.model_dump(mode="json") for f in fw],
                                             [s.model_dump(mode="json") for s in ch])
    if summary is not None:
        r.summary = summary
    r.root_cause_status = "determined" if any(c.kind == CauseKind.ROOT_CAUSE for c in cs) else "undetermined"
    audit.record(session, actor.org_id, actor.id, "rca.content_set", "rca", r.id,
                 {"causes": len(cs), "root_cause_status": r.root_cause_status})
    session.commit()
    return r


def review(session: Session, actor: User, rca_id: uuid.UUID) -> RootCauseAnalysis:
    r = get_rca(session, actor, rca_id)
    _require(session, actor, "rca.review", "rca", r.id)
    if r.status != "draft":
        raise Conflict(f"analysis is {r.status}")
    if actor.id == r.author_id:
        _deny(session, actor, "rca.review", "rca", r.id, "reviewer must differ from the author")
    if not r.causes:
        raise Invalid("add causes (or an explicit unconfirmed explanation) before review")
    r.status, r.reviewed_by, r.reviewed_at = "reviewed", actor.id, now()
    audit.record(session, actor.org_id, actor.id, "rca.reviewed", "rca", r.id, {})
    session.commit()
    return r


def approve(session: Session, actor: User, rca_id: uuid.UUID) -> RootCauseAnalysis:
    r = get_rca(session, actor, rca_id)
    _require(session, actor, "rca.approve", "rca", r.id)
    if r.status != "reviewed":
        raise Conflict(f"analysis is {r.status}, not reviewed")
    if actor.id == r.author_id:
        _deny(session, actor, "rca.approve", "rca", r.id, "approver must differ from the author")
    r.status, r.approved_by, r.approved_at = "approved", actor.id, now()
    audit.record(session, actor.org_id, actor.id, "rca.approved", "rca", r.id, {"version": r.version})
    session.commit()
    return r


def revise(session: Session, actor: User, rca_id: uuid.UUID) -> RootCauseAnalysis:
    """Approved/reviewed analyses are immutable; a revision is a new draft version."""
    old = get_rca(session, actor, rca_id)
    _require(session, actor, "rca.write", "rca", old.id)
    latest = session.scalar(select(func.max(RootCauseAnalysis.version)).where(
        RootCauseAnalysis.incident_id == old.incident_id, RootCauseAnalysis.org_id == actor.org_id))
    if old.version != latest:
        raise Conflict("only the latest version can be revised")
    if old.status == "draft":
        raise Conflict("analysis is still a draft; edit it directly")
    n = RootCauseAnalysis(org_id=actor.org_id, incident_id=old.incident_id, version=old.version  1,
                          supersedes_id=old.id, author_id=actor.id, summary=old.summary, causes=old.causes,
                          five_whys=old.five_whys, attack_chain=old.attack_chain,
                          root_cause_status=old.root_cause_status)
    session.add(n)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "rca.revised", "rca", n.id,
                 {"version": n.version, "supersedes": str(old.id)})
    session.commit()
    return n


def attack_timeline(session: Session, actor: User, incident_id: uuid.UUID) -> dict:
    """Read-only reconstruction. Phase and technique come only from tags carried in evidence.normalized."""
    inc = get_incident(session, actor, incident_id)
    items, unmapped = [], 0
    for e in session.scalars(select(Evidence).where(Evidence.incident_id == inc.id, Evidence.org_id == actor.org_id)):
        tech, phase = e.normalized.get("mitre_technique"), e.normalized.get("attack_phase")
        ok = bool(tech and TECHNIQUE.match(str(tech)) and phase in TACTICS)
        unmapped += 0 if ok else 1
        items.append({"ts": aware(e.event_ts).isoformat(), "evidence_id": str(e.id), "source_system": e.source_system,
                      "entity": e.affected_entity, "event_type": e.event_type,
                      "phase": phase if ok else None, "technique": tech if ok else None})
    items.sort(key=lambda x: x["ts"])
    return {"incident_id": str(inc.id), "events": items, "unmapped_events": unmapped}
