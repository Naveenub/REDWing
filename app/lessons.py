"""Lessons learned and continuous improvement (section 25.9). Every improvement needs a human owner, a priority and a
target date. Agents may only suggest; suggestions are computed from recorded signals and are not records."""
from __future__ import annotations

import datetime as dt
import re
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.coordination import _human_owner
from app.domain import audit
from app.domain.remediation_rules import Priority
from app.models import (
    ActionVerification, Evidence, Finding, HuntSession, Improvement, Inspection, Lesson, RemediationAction, RootCauseAnalysis, User,
    aware, now,
)
from app.domain.enums import Role
from app.services import Conflict, Invalid, NotFound, _deny, _require, get_incident

ASPECTS = ("detection", "containment", "recovery", "communication", "coordination", "decision_quality", "tooling", "other")
IMPROVEMENT_TYPES = ("telemetry", "detection_rule", "correlation", "playbook", "severity_criteria", "approval_process", "escalation",
                     "handoff", "automation", "evidence_collection", "recovery_procedure", "exercise")
THEME = re.compile(r"^[a-z0-9][a-z0-9:_-]{2,78}$")
REF_MODELS = {"finding_ids": Finding, "remediation_ids": RemediationAction, "inspection_ids": Inspection, "rca_ids": RootCauseAnalysis, "hunt_ids": HuntSession}
FLOW = {"open": {"in_progress"}, "in_progress": {"done", "open"}, "done": set(), "cancelled": set()}
PRIVILEGED = (Role.COMMANDER, Role.ADMIN)
MAX_TARGET_DAYS = 730


def record_lesson(session: Session, actor: User, incident_id: uuid.UUID, aspect: str, verdict: str, observation: str,
                  evidence_ids: list[uuid.UUID] | None = None) -> Lesson:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "lesson.record", "incident", inc.id)
    if aspect not in ASPECTS or verdict not in ("worked_well", "needs_improvement") or not observation.strip():
        raise Invalid(f"aspect must be in {ASPECTS}, verdict worked_well|needs_improvement, observation non-empty")
    ids = list(set(evidence_ids or []))
    if ids and len(session.scalars(select(Evidence.id).where(Evidence.id.in_(ids), Evidence.incident_id == inc.id, Evidence.org_id == actor.org_id)).all()) != len(ids):
        raise Invalid("lesson cites evidence that does not exist in this incident")
    l = Lesson(org_id=actor.org_id, incident_id=inc.id, aspect=aspect, verdict=verdict, observation=observation,
               evidence_ids=[str(i) for i in ids], author_id=actor.id)
    session.add(l)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "lesson.recorded", "lesson", l.id, {"aspect": aspect, "verdict": verdict})
    session.commit()
    return l


def _check_refs(session: Session, actor: User, inc, refs: dict) -> dict:
    out = {}
    for key, ids in refs.items():
        model = REF_MODELS.get(key)
        if not model:
            raise Invalid(f"unknown source_refs key {key!r}; allowed: {sorted(REF_MODELS)}")
        uids = list({uuid.UUID(str(i)) for i in ids})
        found = session.scalars(select(model.id).where(model.id.in_(uids), model.org_id == actor.org_id, model.incident_id == inc.id)).all() if uids else []
        if len(found) != len(uids):
            raise Invalid(f"source_refs.{key} references records that do not belong to this incident")
        out[key] = [str(u) for u in uids]
    return out


def create_improvement(session: Session, actor: User, incident_id: uuid.UUID, *, type: str, title: str, description: str,
                       owner_id: uuid.UUID, priority: Priority, target_date: dt.datetime, theme: str,
                       lesson_id: uuid.UUID | None = None, source_refs: dict | None = None) -> Improvement:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "improvement.create", "incident", inc.id)
    if type not in IMPROVEMENT_TYPES:
        raise Invalid(f"type must be one of {IMPROVEMENT_TYPES}")
    if not title.strip() or not description.strip():
        raise Invalid("title and description are required")
    if not THEME.match(theme):
        raise Invalid("theme must be a lowercase slug (letters, digits, : _ -), 3-79 characters")
    _human_owner(session, actor, owner_id)
    n = now()
    if aware(target_date) <= n or aware(target_date) > n + dt.timedelta(days=MAX_TARGET_DAYS):
        raise Invalid(f"target date must be in the future and within {MAX_TARGET_DAYS} days")
    if lesson_id and not session.scalars(select(Lesson.id).where(Lesson.id == lesson_id, Lesson.incident_id == inc.id, Lesson.org_id == actor.org_id)).first():
        raise Invalid("lesson does not belong to this incident")
    imp = Improvement(org_id=actor.org_id, incident_id=inc.id, lesson_id=lesson_id, type=type, title=title, description=description,
                      theme=theme, source_refs=_check_refs(session, actor, inc, source_refs or {}), owner_id=owner_id,
                      priority=int(priority), target_date=target_date, created_by=actor.id)
    session.add(imp)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "improvement.created", "improvement", imp.id,
                 {"type": type, "theme": theme, "owner": str(owner_id), "priority": int(priority)})
    session.commit()
    return imp


def update_improvement_status(session: Session, actor: User, improvement_id: uuid.UUID, status: str, note: str = "") -> Improvement:
    imp = session.scalars(select(Improvement).where(Improvement.id == improvement_id, Improvement.org_id == actor.org_id)).first()
    if not imp:
        raise NotFound("improvement not found")
    _require(session, actor, "improvement.update", "improvement", imp.id)
    privileged = Role(actor.role) in PRIVILEGED
    if actor.id != imp.owner_id and not privileged:
        _deny(session, actor, "improvement.update", "improvement", imp.id, "only the owner, commander or admin may update")
    if status == "cancelled":
        if not privileged:
            _deny(session, actor, "improvement.cancel", "improvement", imp.id, "only a commander or admin may cancel")
        if imp.status in ("done", "cancelled"):
            raise Conflict(f"improvement is already {imp.status}")
        if not note.strip():
            raise Invalid("cancellation requires a reason")
        imp.cancel_reason = note
    elif status not in FLOW.get(imp.status, set()):
        raise Conflict(f"invalid transition {imp.status} -> {status}")
    elif status == "done":
        if not note.strip():
            raise Invalid("completion requires a completion note")
        imp.completion_note, imp.completed_at = note, now()
    prev, imp.status = imp.status, status
    audit.record(session, actor.org_id, actor.id, "improvement.status", "improvement", imp.id, {"from": prev, "to": status, "note": note})
    session.commit()
    return imp


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]"+, "-", text.lower()).strip("-")[:40] or "unspecified"


def suggest_improvements(session: Session, actor: User, incident_id: uuid.UUID) -> list[dict]:
    """Computed from recorded signals only; nothing is written. A human adopts a suggestion via create_improvement."""
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "improvement.suggest", "incident", inc.id)
    org, out = actor.org_id, []
    for i in session.scalars(select(Inspection).where(Inspection.incident_id == inc.id, Inspection.org_id == org)):
        for ch in i.checks:
            if ch["status"] == "inconclusive":
                out.append({"type": "telemetry", "title": f"Add telemetry to verify {ch['check']} ({i.category})",
                            "description": f"Inspection {i.id} could not verify {ch['check']}: {ch['detail']}.",
                            "theme": f"telemetry:{i.category}:{ch['check']}"[:79], "source_refs": {"inspection_ids": [str(i.id)]}, "reason": "inspection check inconclusive"})
    for h in session.scalars(select(HuntSession).where(HuntSession.incident_id == inc.id, HuntSession.org_id == org, HuntSession.status == "completed")):
        present = {s.lower() for s in h.results.get("sources_present", [])}
        for s in h.expected_sources:
            if s.lower() not in present:
                out.append({"type": "telemetry", "title": f"Restore or onboard telemetry source {s}",
                            "description": f"Hunt {h.id} found no events from expected source {s} in its window.",
                            "theme": f"telemetry:source:{_slug(s)}", "source_refs": {"hunt_ids": [str(h.id)]}, "reason": "hunt coverage gap"})
    for r in session.scalars(select(RootCauseAnalysis).where(RootCauseAnalysis.incident_id == inc.id, RootCauseAnalysis.org_id == org)):
        for cz in r.causes:
            if cz["kind"] == "detection_gap":
                out.append({"type": "detection_rule", "title": f"Close detection gap: {cz['statement'][:80]}", "description": cz["statement"],
                            "theme": cz.get("theme") or f"detection-gap:{_slug(cz['statement'])}", "source_refs": {"rca_ids": [str(r.id)]}, "reason": "RCA detection gap"})
    failed = session.scalars(select(ActionVerification.action_id).where(ActionVerification.org_id == org, ActionVerification.passed.is_(False))).all()
    own = {r.id for r in session.scalars(select(RemediationAction).where(RemediationAction.incident_id == inc.id, RemediationAction.org_id == org))}
    hit = sorted({str(a) for a in failed if a in own})
    if hit:
        out.append({"type": "recovery_procedure", "title": "Strengthen remediation verification", "description": f"{len(hit)} remediation action(s) failed verification.",
                    "theme": "remediation-verification-failure", "source_refs": {"remediation_ids": hit}, "reason": "failed verification"})
    have = {i.theme for i in session.scalars(select(Improvement).where(Improvement.incident_id == inc.id, Improvement.org_id == org))}
    seen, final = set(), []
    for s in out:
        if s["theme"] in have or s["theme"] in seen:
            continue
        seen.add(s["theme"])
        final.append(s)
    return final


def recurring_themes(session: Session, actor: User, min_incidents: int = 2) -> list[dict]:
    _require(session, actor, "analytics.read")
    groups: dict[str, list[Improvement]] = {}
    for i in session.scalars(select(Improvement).where(Improvement.org_id == actor.org_id, Improvement.status != "cancelled")):
        groups.setdefault(i.theme, []).append(i)
    rows = [{"theme": t, "incident_count": len({str(i.incident_id) for i in v}), "incidents": sorted({str(i.incident_id) for i in v}),
             "improvements": len(v), "open": sum(i.status in ("open", "in_progress") for i in v), "types": sorted({i.type for i in v})}
            for t, v in groups.items()]
    return sorted([r for r in rows if r["incident_count"] >= min_incidents], key=lambda r: (-r["incident_count"], r["theme"]))
