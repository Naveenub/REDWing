"""Post-incident analytics feed (section 25.11). Computed only from persisted rows; synthetic data is labelled."""
from __future__ import annotations

import datetime as dt

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import lessons, remediation
from app.models import Improvement, Incident, IncidentTransition, Inspection, RootCauseAnalysis, User, aware, now
from app.services import _require


def post_incident_analytics(session: Session, actor: User, at: dt.datetime | None = None) -> dict:
    _require(session, actor, "analytics.read")
    at = at or now()
    org = actor.org_id
    incidents = list(session.scalars(select(Incident).where(Incident.org_id == org)))
    reopened = list(session.scalars(select(IncidentTransition).where(IncidentTransition.org_id == org, IncidentTransition.to_stage == "reopened")))
    insp = list(session.scalars(select(Inspection).where(Inspection.org_id == org)))
    rem = remediation.metrics(session, actor, at)
    rcas = list(session.scalars(select(RootCauseAnalysis).where(RootCauseAnalysis.org_id == org, RootCauseAnalysis.status == "approved")))
    latest = {}
    for r in rcas:
        k = r.incident_id
        if k not in latest or r.version > latest[k].version:
            latest[k] = r
    themes: dict[str, set] = {}
    detection_gaps = 0
    for r in latest.values():
        for cz in r.causes:
            if cz["kind"] == "root_cause" and cz.get("theme"):
                themes.setdefault(cz["theme"], set()).add(str(r.incident_id))
            detection_gaps += cz["kind"] == "detection_gap"
    imps = list(session.scalars(select(Improvement).where(Improvement.org_id == org)))
    playbook = [i for i in imps if i.type == "playbook"]
    month = {}
    for i in incidents:
        key = f"{i.category}|{aware(i.created_at).strftime('%Y-%m')}"
        month[key] = month.get(key, 0) + 1
    by_cat: dict[str, int] = {}
    for i in incidents:
        by_cat[i.category] = by_cat.get(i.category, 0) + 1
    synthetic = sum(i.is_synthetic for i in incidents)
    return {
        "as_of": at.isoformat(),
        "incidents": {"total": len(incidents), "closed": sum(i.stage == "closed" for i in incidents),
                      "reopened_events": len(reopened), "reopened_incidents": len({t.incident_id for t in reopened})},
        "inspections": {"completed": sum(i.status == "completed" for i in insp), "incomplete_justified": sum(i.status == "incomplete_justified" for i in insp),
                        "outstanding": sum(i.status in ("planned", "in_progress") for i in insp),
                        "open_residual_risks": sum(len(i.residual_risks) for i in insp if i.status != "incomplete_justified")},
        "corrective_actions": {"by_priority": rem["by_priority"], "by_status": rem["by_status"], "overdue": rem["overdue"], "blocked": rem["blocked"],
                               "verified_or_closed": rem["verified_or_closed"], "implemented_unverified": rem["implemented_unverified"],
                               "completion_rate": rem["completion_rate"], "avg_seconds_to_verified": rem["avg_seconds_to_verified"]},
        "recurring_root_causes": sorted([{"theme": t, "incident_count": len(v), "incidents": sorted(v)} for t, v in themes.items() if len(v) >= 2],
                                        key=lambda r: (-r["incident_count"], r["theme"])),
        "recurring_improvement_themes": lessons.recurring_themes(session, actor),
        "detection_gaps_in_approved_analyses": detection_gaps,
        "playbook_improvements": {s: sum(i.status == s for i in playbook) for s in ("open", "in_progress", "done", "cancelled")},
        "improvements": {"total": len(imps), "overdue": sum(i.status in ("open", "in_progress") and aware(i.target_date) < at for i in imps)},
        "repeat_incident_trends": {"by_category": by_cat, "by_category_month": month,
                                   "repeat_categories": sorted(c for c, n in by_cat.items() if n > 1)},
        "data_classification": {"synthetic_incidents": synthetic, "total_incidents": len(incidents),
                                "includes_synthetic": synthetic > 0, "synthetic_only": bool(incidents) and synthetic == len(incidents)},
    }
