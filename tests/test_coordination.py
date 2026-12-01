import uuid

import pytest

from app import coordination as co
from app import services as svc
from app.domain.enums import ActionLevel, FindingKind, Stage
from app.models import AuditRecord, Decision
from tests.conftest import HIGH, TS
from tests.test_core import declared, ev, new_inc


def test_workstream_and_task_ownership_rules(session, world):
    inc = new_inc(session, world)
    cmd, an, ag = world["incident_commander"], world["analyst"], world["agent"]
    with pytest.raises(svc.Forbidden):
        co.create_workstream(session, an, inc.id, "Identity", "contain identity", an.id)
    with pytest.raises(svc.Invalid):  # agent cannot own
        co.create_workstream(session, cmd, inc.id, "Identity", "x", ag.id)
    with pytest.raises(svc.Invalid):  # viewer cannot own
        co.create_workstream(session, cmd, inc.id, "Identity", "x", world["viewer"].id)
    ws = co.create_workstream(session, cmd, inc.id, "Identity", "contain identity", an.id)
    with pytest.raises(svc.Forbidden):
        co.create_task(session, ag, ws.id, "t", an.id)
    with pytest.raises(svc.Forbidden):  # analyst may only own their own
        co.create_task(session, an, ws.id, "t", cmd.id)
    with pytest.raises(svc.Invalid):
        co.create_task(session, cmd, ws.id, "t", ag.id)
    t = co.create_task(session, an, ws.id, "Review sign-ins", an.id)
    assert t.owner_id == an.id


def test_task_status_rules(session, world):
    inc = new_inc(session, world)
    cmd, an = world["incident_commander"], world["analyst"]
    ws = co.create_workstream(session, cmd, inc.id, "W", "o", an.id)
    t = co.create_task(session, cmd, ws.id, "T", an.id)
    with pytest.raises(svc.Conflict):
        co.update_task_status(session, an, t.id, "done")
    with pytest.raises(svc.Invalid):
        co.update_task_status(session, an, t.id, "blocked")
    co.update_task_status(session, an, t.id, "blocked", reason="waiting on logs")
    co.update_task_status(session, an, t.id, "in_progress")
    co.update_task_status(session, an, t.id, "done")
    with pytest.raises(svc.Forbidden):
        co.update_task_status(session, an, t.id, "open")
    assert co.update_task_status(session, cmd, t.id, "open").status == "open"


def test_task_update_by_other_analyst_denied(session, world):
    from tests.conftest import make_user
    from app.domain.enums import Role
    inc = new_inc(session, world)
    other = make_user(session, world["org"], Role.ANALYST, "a2@acme.test")
    ws = co.create_workstream(session, world["incident_commander"], inc.id, "W", "o", world["analyst"].id)
    t = co.create_task(session, world["incident_commander"], ws.id, "T", world["analyst"].id)
    with pytest.raises(svc.Forbidden):
        co.update_task_status(session, other, t.id, "in_progress")


def test_decisions_human_only_validated_immutable(session, world):
    inc = new_inc(session, world)
    e = ev(session, world, inc)
    cmd = world["incident_commander"]
    with pytest.raises(svc.Forbidden):
        co.record_decision(session, world["agent"], inc.id, "Isolate", "yes", "because")
    with pytest.raises(svc.Invalid):
        co.record_decision(session, cmd, inc.id, "Isolate", "yes", "  ")
    with pytest.raises(svc.Invalid):
        co.record_decision(session, cmd, inc.id, "Isolate", "yes", "r", evidence_ids=[uuid.uuid4()])
    d = co.record_decision(session, cmd, inc.id, "Isolate host", "isolate", "active beaconing",
                           options_considered=["monitor", "isolate"], evidence_ids=[e.id])
    d.rationale = "edited"
    with pytest.raises(PermissionError):
        session.commit()
    session.rollback()


def test_handoff_requires_ack_and_records_history(session, world):
    inc = declared(session, world)
    c1, c2 = world["incident_commander"], world["commander2"]
    e1 = ev(session, world, inc, "okta", "1")
    e2 = ev(session, world, inc, "aws", "2", {"a": 1})
    svc.add_finding(session, world["analyst"], inc.id, FindingKind.CORROBORATED, "two sources", [e1.id, e2.id])
    svc.add_finding(session, world["analyst"], inc.id, FindingKind.HYPOTHESIS, "maybe phishing", unknowns=["vector"])
    svc.request_action(session, world["agent"], inc.id, kind="revoke_sessions", level=ActionLevel.HUMAN_APPROVED,
                       params={"user": "jdoe"}, idempotency_key="h1")
    with pytest.raises(svc.Forbidden):  # non-commander cannot initiate
        co.initiate_handoff(session, world["analyst"], inc.id, c2.id)
    with pytest.raises(svc.Forbidden):  # other commander cannot initiate
        co.initiate_handoff(session, c2, inc.id, c2.id)
    with pytest.raises(svc.Invalid):
        co.initiate_handoff(session, c1, inc.id, c1.id)
    h = co.initiate_handoff(session, c1, inc.id, c2.id, note="end of shift")
    snap = h.snapshot
    assert len(snap["confirmed_findings"]) == 1 and len(snap["unresolved_hypotheses"]) == 1
    assert len(snap["pending_approvals"]) == 1 and "outstanding_risks" in snap["not_recorded"]
    # no automatic transfer
    assert svc.get_incident(session, c1, inc.id).commander_id == c1.id
    with pytest.raises(svc.Conflict):
        co.initiate_handoff(session, c1, inc.id, c2.id)
    with pytest.raises(svc.Forbidden):  # outgoing commander cannot self-acknowledge
        co.acknowledge_handoff(session, c1, h.id)
    with pytest.raises(svc.Forbidden):  # admin cannot acknowledge on behalf
        co.acknowledge_handoff(session, world["security_admin"], h.id)
    co.acknowledge_handoff(session, c2, h.id, "got it")
    assert svc.get_incident(session, c2, inc.id).commander_id == c2.id
    with pytest.raises(svc.Conflict):
        co.acknowledge_handoff(session, c2, h.id)
    # old commander can no longer advance the incident
    with pytest.raises(svc.Forbidden):
        svc.transition(session, c1, inc.id, Stage.INVESTIGATING)
    svc.transition(session, c2, inc.id, Stage.INVESTIGATING)
    assert session.query(AuditRecord).filter_by(action="handoff.acknowledged").count() == 1


def test_handoff_cancel_and_assign_commander_blocked(session, world):
    inc = declared(session, world)
    c1, c2 = world["incident_commander"], world["commander2"]
    with pytest.raises(svc.Forbidden):  # no side-door transfer
        svc.assign_commander(session, c1, inc.id, c2.id)
    h = co.initiate_handoff(session, c1, inc.id, c2.id)
    with pytest.raises(svc.Forbidden):
        co.cancel_handoff(session, world["analyst"], h.id)
    assert co.cancel_handoff(session, c1, h.id, "not needed").status == "cancelled"
    with pytest.raises(svc.Conflict):
        co.acknowledge_handoff(session, c2, h.id)


def test_coordination_tenant_isolation(session, world):
    inc = declared(session, world)
    other = world["other_admin"]
    with pytest.raises(svc.NotFound):
        co.create_workstream(session, other, inc.id, "W", "o", other.id)
    h = co.initiate_handoff(session, world["incident_commander"], inc.id, world["commander2"].id)
    with pytest.raises(svc.NotFound):
        co.cancel_handoff(session, other, h.id)
    with pytest.raises(svc.NotFound):
        co.acknowledge_handoff(session, other, h.id)
