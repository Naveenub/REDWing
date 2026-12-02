"""Post-incident inspection (section 25.1). A check passes only on fresh positive telemetry; the absence of
alerts or evidence is INCONCLUSIVE, never clean."""
from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import remediation as rem
from app.coordination import _human_owner
from app.domain import audit
from app.domain.inspection_catalog import CATALOG, REMEDIATION_CATEGORY
from app.domain.remediation_rules import Category
from app.models import Evidence, Finding, Incident, Inspection, RemediationAction, User, aware, now
from app.domain.enums import Role
from app.services import Conflict, Invalid, NotFound, _deny, _require, get_incident

TERMINAL = ("completed", "incomplete_justified")
EXPOSURE = ("confirmed", "suspected", "unsubstantiated")
PRIVILEGED = (Role.COMMANDER, Role.ADMIN)


def get_inspection(session: Session, actor: User, inspection_id: uuid.UUID) -> Inspection:
    i = session.scalars(select(Inspection).where(Inspection.id == inspection_id,
                                                 Inspection.org_id == actor.org_id)).first()
    if not i:
        raise NotFound("inspection not found")
    return i


def create_inspection(session: Session, actor: User, incident_id: uuid.UUID, category: str, owner_id: uuid.UUID,
                      checks: list[str] | None = None) -> Inspection:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "inspection.create", "incident", inc.id)
    if category not in CATALOG:
        raise Invalid(f"unknown inspection category; choose one of {sorted(CATALOG)}")
    _human_owner(session, actor, owner_id)
    chosen = list(dict.fromkeys(checks)) if checks else list(CATALOG[category])
    if set(chosen) - set(CATALOG[category]):
        raise Invalid(f"unknown checks for {category}: {sorted(set(chosen) - set(CATALOG[category]))}")
    i = Inspection(org_id=actor.org_id, incident_id=inc.id, category=category, owner_id=owner_id,
                   scope={"checks": chosen}, created_by=actor.id)
    session.add(i)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "inspection.created", "inspection", i.id,
                 {"category": category, "owner": str(owner_id), "checks": len(chosen)})
    session.commit()
    return i


def _evaluate(insp: Inspection, evidence: list[Evidence]) -> list[dict]:
    out = []
    for check in insp.scope["checks"]:
        pass_t, fail_t = f"inspect.{insp.category}.{check}.pass", f"inspect.{insp.category}.{check}.fail"
        rel = [e for e in evidence if e.event_type in (pass_t, fail_t)]
        if not rel:
            out.append({"check": check, "status": "inconclusive", "evidence_ids": [],
                        "detail": "no telemetry attests this check"})
            continue
        latest = max(rel, key=lambda e: (aware(e.event_ts), e.event_type == fail_t))  # tie: failure wins
        if latest.event_type == fail_t:
            out.append({"check": check, "status": "failed", "evidence_ids": [str(latest.id)],
                        "detail": "latest attestation reports failure"})
        elif aware(latest.ingested_at) < aware(insp.created_at):
            out.append({"check": check, "status": "inconclusive", "evidence_ids": [str(latest.id)],
                        "detail": "latest passing evidence predates this inspection"})
        else:
            out.append({"check": check, "status": "passed", "evidence_ids": [str(latest.id)],
                        "detail": "fresh passing telemetry"})
    return out


def run_inspection(session: Session, actor: User, inspection_id: uuid.UUID) -> Inspection:
    insp = get_inspection(session, actor, inspection_id)
    _require(session, actor, "inspection.run", "inspection", insp.id)
    if insp.status in TERMINAL:
        raise Conflict(f"inspection is {insp.status}")
    evid = list(session.scalars(select(Evidence).where(
        Evidence.incident_id == insp.incident_id, Evidence.org_id == actor.org_id,
        Evidence.event_type.like(f"inspect.{insp.category}.%")).execution_options(populate_existing=True)))
    results = _evaluate(insp, evid)
    failed = [r["check"] for r in results if r["status"] == "failed"]
    gaps = [r["check"] for r in results if r["status"] == "inconclusive"]
    findings = list(session.scalars(select(Finding).where(Finding.incident_id == insp.incident_id,
                                                          Finding.org_id == actor.org_id)))
    risks = [f"{c}: check failed" for c in failed] + [f"{c}: not verified, no fresh telemetry" for c in gaps]
    if insp.category == "data_protection" and insp.data_exposure == "undetermined":
        risks.append("data exposure not yet determined")
    insp.checks, insp.failed_checks, insp.residual_risks = results, failed, risks
    insp.evidence_reviewed = sorted({i for r in results for i in r["evidence_ids"]})
    insp.confirmed_findings = [str(f.id) for f in findings if f.kind in ("confirmed", "corroborated")]
    insp.unresolved_hypotheses = [str(f.id) for f in findings if f.kind in ("hypothesis", "unknown", "contradictory")]
    insp.recommended_actions = ([f"remediate failed check {c}" for c in failed]
                                + [f"collect telemetry to verify {c}" for c in gaps])
    insp.verification_status = ("issues_found" if failed else "inconclusive" if gaps else "clean_within_scope")
    insp.status, insp.ran_at = "in_progress", now()
    audit.record(session, actor.org_id, actor.id, "inspection.run", "inspection", insp.id,
                 {"verification_status": insp.verification_status, "failed": failed, "inconclusive": gaps})
    session.commit()
    return insp


def complete_inspection(session: Session, actor: User, inspection_id: uuid.UUID) -> Inspection:
    insp = get_inspection(session, actor, inspection_id)
    _require(session, actor, "inspection.complete", "inspection", insp.id)
    if actor.id != insp.owner_id and Role(actor.role) not in PRIVILEGED:
        _deny(session, actor, "inspection.complete", "inspection", insp.id, "only the owner, commander or admin may complete")
    if insp.status != "in_progress" or not insp.ran_at:
        raise Conflict("run the inspection before completing it")
    insp.status, insp.completed_at = "completed", now()
    audit.record(session, actor.org_id, actor.id, "inspection.completed", "inspection", insp.id,
                 {"verification_status": insp.verification_status})
    session.commit()
    return insp


def mark_incomplete(session: Session, actor: User, inspection_id: uuid.UUID, justification: str) -> Inspection:
    insp = get_inspection(session, actor, inspection_id)
    _require(session, actor, "inspection.justify", "inspection", insp.id)
    if actor.id == insp.owner_id:
        _deny(session, actor, "inspection.justify", "inspection", insp.id, "owner cannot approve their own incompleteness justification")
    if insp.status in TERMINAL:
        raise Conflict(f"inspection is {insp.status}")
    if len(justification.strip()) < 10:
        raise Invalid("a substantive justification is required")
    insp.status, insp.incomplete_justification, insp.justified_by = "incomplete_justified", justification, actor.id
    audit.record(session, actor.org_id, actor.id, "inspection.marked_incomplete", "inspection", insp.id,
                 {"justification": justification})
    session.commit()
    return insp


def set_data_exposure(session: Session, actor: User, inspection_id: uuid.UUID, value: str,
                      evidence_ids: list[uuid.UUID]) -> Inspection:
    """Human determination. Every value other than 'undetermined' must cite evidence."""
    insp = get_inspection(session, actor, inspection_id)
    _require(session, actor, "inspection.complete", "inspection", insp.id)
    if actor.id != insp.owner_id and Role(actor.role) not in PRIVILEGED:
        _deny(session, actor, "inspection.complete", "inspection", insp.id, "only the owner, commander or admin may determine exposure")
    if insp.category != "data_protection":
        raise Invalid("exposure is determined in data_protection inspections")
    if value not in EXPOSURE:
        raise Invalid(f"value must be one of {EXPOSURE}")
    if insp.status in TERMINAL:
        raise Conflict(f"inspection is {insp.status}")
    ids = list(set(evidence_ids))
    found = session.scalars(select(Evidence.id).where(Evidence.id.in_(ids), Evidence.incident_id == insp.incident_id,
                                                      Evidence.org_id == actor.org_id)).all() if ids else []
    if not ids or len(found) != len(ids):
        raise Invalid("exposure determinations must cite evidence from this incident")
    insp.data_exposure, insp.data_exposure_evidence = value, [str(i) for i in ids]
    audit.record(session, actor.org_id, actor.id, "inspection.data_exposure_set", "inspection", insp.id,
                 {"value": value, "evidence": insp.data_exposure_evidence})
    session.commit()
    return insp


def actions_from_inspection(session: Session, actor: User, inspection_id: uuid.UUID) -> list[RemediationAction]:
    """Failed checks become remediation actions, unverified checks become telemetry-gap actions. Idempotent."""
    insp = get_inspection(session, actor, inspection_id)
    if not insp.ran_at:
        raise Conflict("run the inspection first")
    created = []
    for r in insp.checks:
        if r["status"] == "passed":
            continue
        ref = f"inspection:{insp.id}:{r['check']}"
        if session.scalars(select(RemediationAction.id).where(RemediationAction.org_id == actor.org_id,
                                                              RemediationAction.source_ref == ref)).first():
            continue
        failed = r["status"] == "failed"
        created.append(rem.create_action(
            session, actor, insp.incident_id,
            title=f"Inspection {insp.category}/{r['check']}: {'failed' if failed else 'telemetry gap'}",
            description=f"{r['detail']} (inspection {insp.id})",
            category=Category(REMEDIATION_CATEGORY[insp.category]) if failed else Category.LOGGING,
            evidence_ids=[uuid.UUID(i) for i in r["evidence_ids"]],
            business_justification=f"Post-incident inspection result '{r['status']}'; to be refined by owner",
            auto_generated=True, source_ref=ref))
    return created


def inspection_gate(session: Session, inc: Incident) -> str | None:
    """Section 25.10 item 5: at least one inspection, and none still outstanding."""
    rows = list(session.scalars(select(Inspection).where(Inspection.incident_id == inc.id,
                                                         Inspection.org_id == inc.org_id)))
    if not rows:
        return "no post-incident inspection exists; complete one or record an approved incompleteness justification"
    open_ = [str(i.id) for i in rows if i.status not in TERMINAL]
    return f"inspections still outstanding: {open_}" if open_ else None
