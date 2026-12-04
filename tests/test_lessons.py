import datetime as dt
import uuid

import pytest

from app import lessons as ls
from app import remediation as rem
from app import services as svc
from app.domain.remediation_rules import Priority
from app.models import Improvement
from tests.agent_helpers import scenario
from tests.report_helpers import FUTURE, rich
from tests.test_remediation import generated, to_pending_verification


def imp(s, w, inc, **kw):
    base = dict(type="telemetry", title="Add DNS telemetry", description="gap found in hunt", owner_id=w["analyst"].id,
                priority=Priority.HIGH, target_date=FUTURE(30), theme="telemetry:source:dns")
    base.update(kw)
    return ls.create_improvement(s, w["incident_commander"], inc.id, **base)


def test_record_lesson_rules(session, world):
    inc, ids = scenario(session, world)
    an = world["analyst"]
    for bad in (("nonsense", "worked_well", "x"), ("detection", "great", "x"), ("detection", "worked_well", "  ")):
        with pytest.raises(svc.Invalid):
            ls.record_lesson(session, an, inc.id, *bad)
    with pytest.raises(svc.Invalid):
        ls.record_lesson(session, an, inc.id, "detection", "worked_well", "ok", [uuid.uuid4()])
    for who in ("viewer", "agent"):
        with pytest.raises(svc.Forbidden):
            ls.record_lesson(session, world[who], inc.id, "detection", "worked_well", "ok")
    l = ls.record_lesson(session, an, inc.id, "detection", "worked_well", "EDR fired fast", [ids["edr"]])
    assert l.evidence_ids == [str(ids["edr"])]


def test_improvement_requires_owner_priority_date_and_valid_refs(session, world):
    inc, _ = scenario(session, world)
    an, cmd = world["analyst"], world["incident_commander"]
    with pytest.raises(svc.Forbidden):
        ls.create_improvement(session, an, inc.id, type="telemetry", title="t", description="d", owner_id=an.id,
                              priority=Priority.LOW, target_date=FUTURE(), theme="telemetry:x")
    cases = [dict(owner_id=world["agent"].id), dict(owner_id=world["viewer"].id), dict(type="astrology"), dict(title="  "),
             dict(theme="Bad Theme"), dict(theme="ab"), dict(target_date=FUTURE(-1)), dict(target_date=FUTURE(800)),
             dict(source_refs={"nonsense_ids": []}), dict(source_refs={"finding_ids": [str(uuid.uuid4())]}), dict(lesson_id=uuid.uuid4())]
    for c in cases:
        with pytest.raises(svc.Invalid):
            imp(session, world, inc, **c)
    ok = imp(session, world, inc)
    assert ok.owner_id == an.id and ok.priority == 2 and ok.status == "open" and ok.theme == "telemetry:source:dns"


def test_status_flow_and_permissions(session, world):
    inc, _ = scenario(session, world)
    an, cmd = world["analyst"], world["incident_commander"]
    i = imp(session, world, inc)
    from tests.conftest import make_user
    from app.domain.enums import Role
    other = make_user(session, world["org"], Role.ANALYST, "a7@acme.test")
    with pytest.raises(svc.Forbidden):
        ls.update_improvement_status(session, other, i.id, "in_progress")
    with pytest.raises(svc.Conflict):
        ls.update_improvement_status(session, an, i.id, "done", "x")  # must start first
    ls.update_improvement_status(session, an, i.id, "in_progress")
    with pytest.raises(svc.Invalid):
        ls.update_improvement_status(session, an, i.id, "done", "  ")
    done = ls.update_improvement_status(session, an, i.id, "done", "DNS logs onboarded, see CHG-77")
    assert done.status == "done" and done.completed_at
    with pytest.raises(svc.Conflict):
        ls.update_improvement_status(session, cmd, i.id, "in_progress")
    j = imp(session, world, inc, theme="detection-gap:impossible-travel")
    with pytest.raises(svc.Forbidden):
        ls.update_improvement_status(session, an, j.id, "cancelled", "no longer needed")
    with pytest.raises(svc.Invalid):
        ls.update_improvement_status(session, cmd, j.id, "cancelled", "")
    assert ls.update_improvement_status(session, cmd, j.id, "cancelled", "superseded by platform change").status == "cancelled"


def test_suggestions_from_recorded_signals_only_and_dedupe(session, world):
    inc, ids = rich(session, world)
    n_before = session.query(Improvement).count()
    sug = ls.suggest_improvements(session, world["agent"], inc.id)  # agents may suggest
    themes = {s["theme"] for s in sug}
    assert session.query(Improvement).count() == n_before  # suggestions are not records
    assert "telemetry:identity:credential_rotation_verified" in themes  # inconclusive inspection check
    assert "telemetry:data_protection:data_access_exfiltration" in themes
    assert "stolen-session-token" not in themes and any(t.startswith("detection-gap:") for t in themes)  # RCA detection gap
    assert "telemetry:source:dns-resolver" not in themes  # already adopted as an improvement
    assert all(s["type"] in ls.IMPROVEMENT_TYPES and s["reason"] and s["source_refs"] for s in sug)
    with pytest.raises(svc.Forbidden):
        ls.suggest_improvements(session, world["viewer"], inc.id)
    with pytest.raises(svc.Forbidden):
        ls.create_improvement(session, world["agent"], inc.id, type="telemetry", title="t", description="d", owner_id=world["analyst"].id,
                              priority=Priority.LOW, target_date=FUTURE(), theme="telemetry:x")


def test_failed_verification_and_hunt_gap_signals(session, world):
    inc, _, acts = generated(session, world)
    to_pending_verification(session, world, acts[0])
    rem.record_verification(session, world["commander2"], acts[0].id,
                            [{"name": "sessions revoked", "passed": False, "detail": "3 sessions still active"}])
    sug = ls.suggest_improvements(session, world["analyst"], inc.id)
    hit = [s for s in sug if s["theme"] == "remediation-verification-failure"]
    assert hit and hit[0]["source_refs"]["remediation_ids"] == [str(acts[0].id)]
    adopted = imp(session, world, inc, theme="remediation-verification-failure", type="recovery_procedure",
                  source_refs=hit[0]["source_refs"])
    assert adopted.source_refs == hit[0]["source_refs"]
    assert not [s for s in ls.suggest_improvements(session, world["analyst"], inc.id) if s["theme"] == "remediation-verification-failure"]


def test_recurring_themes_across_incidents(session, world):
    a, _ = rich(session, world, "a")
    b, _ = rich(session, world, "b")
    only_b = imp(session, world, b, theme="approval-bottleneck")
    cancelled = imp(session, world, a, theme="stale-theme")
    cancelled2 = imp(session, world, b, theme="stale-theme")
    ls.update_improvement_status(session, world["incident_commander"], cancelled.id, "cancelled", "dup")
    rows = ls.recurring_themes(session, world["analyst"])
    by = {r["theme"]: r for r in rows}
    assert by["telemetry:source:dns-resolver"]["incident_count"] == 2 and sorted(by["telemetry:source:dns-resolver"]["incidents"]) == sorted([str(a.id), str(b.id)])
    assert "approval-bottleneck" not in by and "stale-theme" not in by  # single incident / cancelled ignored
    assert by["telemetry:source:dns-resolver"]["open"] == 2
    assert [r["theme"] for r in ls.recurring_themes(session, world["analyst"], min_incidents=1)][0] == "telemetry:source:dns-resolver"
    with pytest.raises(svc.Forbidden):
        ls.recurring_themes(session, world["viewer"])
    assert ls.recurring_themes(session, world["other_admin"], 1) == []
