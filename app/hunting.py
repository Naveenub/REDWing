"""Residual threat hunting (section 25.2): read-only retrospective search over evidence already in the platform.
A clean result is only claimed when expected telemetry sources actually have events in the window."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain import audit
from app.models import Evidence, HuntSession, IncidentTransition, User, aware, now
from app.services import Conflict, Invalid, NotFound, _require, get_incident
from app import services as svc

IOC_TYPES = {"ip", "domain", "user", "host", "hash", "key", "other"}
MAX_WINDOW_DAYS = 365
LIMITATIONS = [
    "search covers only evidence ingested into this platform",
    "matching is entity equality or case-insensitive substring; encoded or obfuscated indicators are not detected",
]


def get_hunt(session: Session, actor: User, hunt_id: uuid.UUID) -> HuntSession:
    h = session.scalars(select(HuntSession).where(HuntSession.id == hunt_id, HuntSession.org_id == actor.org_id)).first()
    if not h:
        raise NotFound("hunt not found")
    return h


def create_hunt(session: Session, actor: User, incident_id: uuid.UUID, indicators: list[dict],
                window_start: dt.datetime, window_end: dt.datetime, expected_sources: list[str] | None = None) -> HuntSession:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "hunt.run", "incident", inc.id)
    if not indicators or len(indicators) > 100:
        raise Invalid("provide between 1 and 100 indicators")
    clean = []
    for ind in indicators:
        t, v = str(ind.get("type", "")).lower(), str(ind.get("value", "")).strip()
        if t not in IOC_TYPES or not (3 <= len(v) <= 200):
            raise Invalid(f"indicator needs type in {sorted(IOC_TYPES)} and a value of 3-200 characters")
        clean.append({"type": t, "value": v})
    ws, we = aware(window_start), aware(window_end)
    if ws >= we or we - ws > dt.timedelta(days=MAX_WINDOW_DAYS):
        raise Invalid(f"window must be ordered and at most {MAX_WINDOW_DAYS} days")
    h = HuntSession(org_id=actor.org_id, incident_id=inc.id, created_by=actor.id, indicators=clean,
                    window_start=ws, window_end=we, expected_sources=sorted({s.strip() for s in (expected_sources or []) if s.strip()}))
    session.add(h)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "hunt.created", "hunt", h.id,
                 {"indicators": len(clean), "window": [ws.isoformat(), we.isoformat()]})
    session.commit()
    return h


def run_hunt(session: Session, actor: User, hunt_id: uuid.UUID) -> HuntSession:
    h = get_hunt(session, actor, hunt_id)
    _require(session, actor, "hunt.run", "hunt", h.id)
    if h.assessment == "confirmed_continued_compromise":
        raise Conflict("hunt already confirmed as continued compromise")
    inc = get_incident(session, actor, h.incident_id)
    in_scope = {e.lower() for e in session.scalars(select(Evidence.affected_entity).where(
        Evidence.incident_id == inc.id, Evidence.org_id == actor.org_id))}
    containment = session.scalars(select(IncidentTransition.at).where(
        IncidentTransition.incident_id == inc.id, IncidentTransition.org_id == actor.org_id,
        IncidentTransition.to_stage == "containing").order_by(IncidentTransition.at).limit(1)).first()
    containment = aware(containment) if containment else None
    window = list(session.scalars(select(Evidence).where(
        Evidence.org_id == actor.org_id, Evidence.event_ts >= h.window_start, Evidence.event_ts <= h.window_end)))
    hits, additional, related, new_entities = [], [], set(), set()
    for e in window:
        text = e.raw_canonical.lower()
        for ind in h.indicators:
            v = ind["value"].lower()
            if e.affected_entity.lower() != v and v not in text:
                continue
            other_incident = e.incident_id != inc.id
            out_of_scope = e.affected_entity.lower() not in in_scope
            post = bool(containment and aware(e.event_ts) > containment)
            is_additional = other_incident or out_of_scope or post
            hits.append({"evidence_id": str(e.id), "incident_id": str(e.incident_id), "indicator": ind["value"],
                         "entity": e.affected_entity, "source_system": e.source_system,
                         "event_ts": aware(e.event_ts).isoformat(), "additional": is_additional,
                         "reasons": [r for r, f in (("other_incident", other_incident), ("entity_outside_incident_scope", out_of_scope),
                                                    ("after_containment", post)) if f]})
            if is_additional:
                additional.append(str(e.id))
                if other_incident:
                    related.add(str(e.incident_id))
                if out_of_scope:
                    new_entities.add(e.affected_entity)
            break
    present = {e.source_system.lower() for e in window}
    missing = [s for s in h.expected_sources if s.lower() not in present]
    limits = list(LIMITATIONS)
    if not h.expected_sources:
        limits.append("no expected telemetry sources were declared, so coverage of the window is unknown")
    limits += [f"no events from expected source '{s}' in the window" for s in missing]
    if additional:
        assessment = "additional_suspicious_evidence"
    elif not h.expected_sources or missing:
        assessment = "investigation_incomplete_insufficient_telemetry"
    else:
        assessment = "no_additional_evidence_within_scope"
    h.results = {"hits": hits, "additional_evidence_ids": additional, "related_incidents": sorted(related),
                 "new_entities": sorted(new_entities), "sources_present": sorted(present),
                 "containment_at": containment.isoformat() if containment else None}
    h.coverage_limitations, h.assessment, h.status, h.ran_at = limits, assessment, "completed", now()
    audit.record(session, actor.org_id, actor.id, "hunt.run", "hunt", h.id,
                 {"assessment": assessment, "hits": len(hits), "additional": len(additional)})
    session.commit()
    return h


def confirm_continued_compromise(session: Session, actor: User, hunt_id: uuid.UUID, evidence_ids: list[uuid.UUID],
                                 rationale: str) -> HuntSession:
    """Only a human commander/admin can make this call; it must cite additional hits. Reopens a closed incident."""
    h = get_hunt(session, actor, hunt_id)
    _require(session, actor, "hunt.confirm", "hunt", h.id)
    if h.status != "completed":
        raise Conflict("run the hunt first")
    ids = {str(i) for i in evidence_ids}
    if not ids or not ids <= set(h.results.get("additional_evidence_ids", [])) or not rationale.strip():
        raise Invalid("cite evidence from this hunt's additional hits and give a rationale")
    h.assessment, h.confirmed_by, h.confirm_rationale, h.confirm_evidence_ids = (
        "confirmed_continued_compromise", actor.id, rationale, sorted(ids))
    audit.record(session, actor.org_id, actor.id, "hunt.confirmed_continued_compromise", "hunt", h.id,
                 {"evidence": sorted(ids), "rationale": rationale})
    session.commit()
    inc = get_incident(session, actor, h.incident_id)
    if inc.stage == "closed":
        svc.transition(session, actor, inc.id, svc.Stage.REOPENED, f"continued compromise confirmed by hunt {h.id}")
    return h
