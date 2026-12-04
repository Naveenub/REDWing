import datetime as dt

import pytest

from app import analytics as an
from app import services as svc
from app.models import Incident, IncidentTransition
from tests.conftest import TS
from tests.report_helpers import rich


def test_empty_org_is_all_zero_without_errors(session, world):
    a = an.post_incident_analytics(session, world["analyst"])
    assert a["incidents"] == {"total": 0, "closed": 0, "reopened_events": 0, "reopened_incidents": 0}
    assert a["inspections"]["outstanding"] == 0 and a["corrective_actions"]["completion_rate"] is None
    assert a["recurring_root_causes"] == [] and a["data_classification"] == {
        "synthetic_incidents": 0, "total_incidents": 0, "includes_synthetic": False, "synthetic_only": False}


def test_numbers_come_from_persisted_records(session, world):
    inc, _ = rich(session, world)
    a = an.post_incident_analytics(session, world["analyst"])
    assert a["incidents"]["total"] == 1 and a["incidents"]["closed"] == 0
    assert a["inspections"] == {"completed": 2, "incomplete_justified": 0, "outstanding": 0, "open_residual_risks": 3}
    ca = a["corrective_actions"]
    assert ca["by_status"] == {"verified": 1, "risk_accepted": 1, "assigned": 1} and ca["overdue"] == 1
    assert ca["verified_or_closed"] == 1 and ca["implemented_unverified"] == 0 and ca["avg_seconds_to_verified"] > 0
    assert a["detection_gaps_in_approved_analyses"] == 1
    assert a["improvements"] == {"total": 1, "overdue": 0}
    assert a["playbook_improvements"] == {"open": 0, "in_progress": 0, "done": 0, "cancelled": 0}
    assert a["data_classification"]["synthetic_only"] is True and a["data_classification"]["includes_synthetic"] is True


def test_closed_and_reopened_counts(session, world):
    inc, _ = rich(session, world)
    session.get(Incident, inc.id).stage = "closed"
    session.add(IncidentTransition(org_id=world["org"].id, incident_id=inc.id, from_stage="closed", to_stage="reopened",
                                   actor_id=world["incident_commander"].id, at=TS))
    session.commit()
    a = an.post_incident_analytics(session, world["analyst"])
    assert a["incidents"] == {"total": 1, "closed": 1, "reopened_events": 1, "reopened_incidents": 1}


def test_recurring_root_causes_and_repeat_trends(session, world):
    a, _ = rich(session, world, "a")
    b, _ = rich(session, world, "b")
    out = an.post_incident_analytics(session, world["analyst"])
    assert out["recurring_root_causes"] == [{"theme": "stolen-session-token", "incident_count": 2, "incidents": sorted([str(a.id), str(b.id)])}]
    assert out["recurring_improvement_themes"][0]["theme"] == "telemetry:source:dns-resolver"
    t = out["repeat_incident_trends"]
    month = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")
    assert t["by_category"] == {"identity": 2} and t["repeat_categories"] == ["identity"] and t["by_category_month"] == {f"identity|{month}": 2}
    assert out["detection_gaps_in_approved_analyses"] == 2


def test_real_incidents_flip_the_synthetic_label(session, world):
    rich(session, world)
    svc.create_incident(session, world["analyst"], "Real (non-synthetic) incident", "endpoint", synthetic=False)
    d = an.post_incident_analytics(session, world["analyst"])["data_classification"]
    assert d == {"synthetic_incidents": 1, "total_incidents": 2, "includes_synthetic": True, "synthetic_only": False}


def test_permissions_and_tenant_isolation(session, world):
    rich(session, world)
    with pytest.raises(svc.Forbidden):
        an.post_incident_analytics(session, world["viewer"])
    with pytest.raises(svc.Forbidden):
        an.post_incident_analytics(session, world["agent"])
    other = an.post_incident_analytics(session, world["other_admin"])
    assert other["incidents"]["total"] == 0 and other["corrective_actions"]["by_status"] == {}
    assert an.post_incident_analytics(session, world["compliance_legal"])["incidents"]["total"] == 1
