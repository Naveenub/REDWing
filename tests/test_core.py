import datetime as dt
import uuid

import pytest
from sqlalchemy import text

from app import services as svc
from app.domain import audit
from app.domain.enums import ActionLevel, ActionStatus, FindingKind, Severity, Stage
from app.domain.lifecycle import CLOSURE_CHECKS
from app.domain.severity import SeverityInputs, compute, reassess
from app.models import AuditRecord, Evidence, ActionRequest
from tests.conftest import HIGH, LOW, TS


def new_inc(s, w):
    return svc.create_incident(s, w["analyst"], "Synthetic admin compromise", "identity", synthetic=True)


def ev(s, w, inc, src="okta", eid="e1", raw=None):
    return svc.add_evidence(s, w["analyst"], inc.id, source_system=src, source_event_id=eid,
                            event_type="auth.fail", affected_entity="user:jdoe", event_ts=TS,
                            raw=raw or {"k": "v"}, raw_ref=f"{src}://{eid}", synthetic=True)


def declared(s, w):
    inc = new_inc(s, w)
    svc.assign_commander(s, w["incident_commander"], inc.id, w["incident_commander"].id)
    svc.assess_severity(s, w["analyst"], inc.id, HIGH)
    svc.transition(s, w["analyst"], inc.id, Stage.TRIAGE)
    # triage needs ALERT_RECEIVED -> TRIAGE (analyst); declare as commander
    svc.transition(s, w["incident_commander"], inc.id, Stage.DECLARED)
    return inc


# --- severity ---
def test_severity_high_and_low():
    assert compute(HIGH)[0] == Severity.SEV1
    assert compute(LOW)[0] == Severity.SEV4


def test_low_confidence_does_not_lower_severity():
    low_conf = HIGH.model_copy(update={"evidence_confidence": 0.0})
    assert compute(low_conf)[0] == compute(HIGH)[0]


def test_no_auto_downgrade():
    assert reassess(Severity.SEV1, Severity.SEV4) == Severity.SEV1
    assert reassess(Severity.SEV3, Severity.SEV1) == Severity.SEV1


def test_override_requires_commander_and_reason(session, world):
    inc = new_inc(session, world)
    svc.assess_severity(session, world["analyst"], inc.id, HIGH)
    with pytest.raises(svc.Forbidden):
        svc.assess_severity(session, world["analyst"], inc.id, LOW, override=Severity.SEV4, reason="x")
    with pytest.raises(svc.Invalid):
        svc.assess_severity(session, world["incident_commander"], inc.id, LOW, override=Severity.SEV4)
    out = svc.assess_severity(session, world["incident_commander"], inc.id, LOW,
                              override=Severity.SEV3, reason="confirmed benign scanner")
    assert out.severity == 3


def test_reassess_keeps_higher_severity(session, world):
    inc = new_inc(session, world)
    svc.assess_severity(session, world["analyst"], inc.id, HIGH)
    out = svc.assess_severity(session, world["analyst"], inc.id, LOW)
    assert out.severity == 1


# --- lifecycle ---
def test_invalid_transition_rejected(session, world):
    inc = new_inc(session, world)
    with pytest.raises(svc.Conflict):
        svc.transition(session, world["analyst"], inc.id, Stage.CLOSED)


def test_declare_requires_commander_and_severity(session, world):
    inc = new_inc(session, world)
    svc.transition(session, world["analyst"], inc.id, Stage.TRIAGE)
    svc.assign_commander(session, world["incident_commander"], inc.id, world["incident_commander"].id)
    with pytest.raises(svc.Conflict):
        svc.transition(session, world["incident_commander"], inc.id, Stage.DECLARED)


def test_agent_cannot_transition_and_denial_is_audited(session, world):
    inc = new_inc(session, world)
    with pytest.raises(svc.Forbidden):
        svc.transition(session, world["agent"], inc.id, Stage.TRIAGE)
    denied = session.query(AuditRecord).filter_by(action="authz.denied").count()
    assert denied == 1


def test_only_assigned_commander_advances(session, world):
    inc = declared(session, world)
    with pytest.raises(svc.Forbidden):
        svc.transition(session, world["commander2"], inc.id, Stage.INVESTIGATING)
    svc.transition(session, world["incident_commander"], inc.id, Stage.INVESTIGATING)


def test_closure_requires_full_checklist(session, world):
    inc = declared(session, world)
    cmd = world["incident_commander"]
    # fast-forward legal path
    for st in (Stage.INVESTIGATING, Stage.CONTAINMENT_PLANNED):
        svc.transition(session, cmd, inc.id, st)
    a = svc.request_action(session, world["agent"], inc.id, kind="disable_account", level=ActionLevel.HUMAN_APPROVED,
                           params={"user": "jdoe"}, idempotency_key="k-close")
    svc.approve_action(session, world["approver"], a.id)
    for st in (Stage.CONTAINING, Stage.ERADICATION, Stage.RECOVERY, Stage.VALIDATION, Stage.CLOSURE_REVIEW):
        svc.transition(session, cmd, inc.id, st)
    with pytest.raises(svc.Conflict):
        svc.transition(session, cmd, inc.id, Stage.CLOSED)
    from tests.inspection_helpers import justify_inspection
    with pytest.raises(svc.Conflict, match="inspection"):
        svc.set_closure_check(session, cmd, inc.id, "post_incident_inspection_done_or_justified", True)
    justify_inspection(session, world, inc)
    for k in CLOSURE_CHECKS:
        svc.set_closure_check(session, cmd, inc.id, k, True)
    assert svc.transition(session, cmd, inc.id, Stage.CLOSED).stage == "closed"
    assert svc.transition(session, cmd, inc.id, Stage.REOPENED).stage == "reopened"


def test_containing_requires_approved_action(session, world):
    inc = declared(session, world)
    cmd = world["incident_commander"]
    svc.transition(session, cmd, inc.id, Stage.INVESTIGATING)
    svc.transition(session, cmd, inc.id, Stage.CONTAINMENT_PLANNED)
    with pytest.raises(svc.Conflict):
        svc.transition(session, cmd, inc.id, Stage.CONTAINING)


# --- evidence ---
def test_evidence_hash_and_verify(session, world):
    inc = new_inc(session, world)
    ev(session, world, inc)
    assert svc.verify_evidence(session, world["analyst"], inc.id) == {"ok": True, "checked": 1, "mismatched_evidence_ids": []}


def test_evidence_orm_update_blocked(session, world):
    inc = new_inc(session, world)
    e = ev(session, world, inc)
    e.raw_canonical = "{}"
    with pytest.raises(PermissionError):
        session.commit()
    session.rollback()


def test_evidence_tamper_detected_via_raw_sql(session, world):
    inc = new_inc(session, world)
    e = ev(session, world, inc)
    session.execute(text("UPDATE evidence SET raw_canonical='{\"k\":\"evil\"}' WHERE id=:i"), {"i": e.id.hex})
    session.commit()
    res = svc.verify_evidence(session, world["analyst"], inc.id)
    assert res["ok"] is False and res["mismatched_evidence_ids"] == [str(e.id)]


def test_duplicate_source_event_rejected(session, world):
    inc = new_inc(session, world)
    ev(session, world, inc)
    with pytest.raises(Exception):
        ev(session, world, inc)
    session.rollback()


# --- findings ---
def test_finding_rules(session, world):
    inc = new_inc(session, world)
    e1, e2 = ev(session, world, inc, "okta", "1"), ev(session, world, inc, "aws", "2", {"a": 1})
    with pytest.raises(svc.Invalid):
        svc.add_finding(session, world["analyst"], inc.id, FindingKind.CONFIRMED, "no evidence")
    with pytest.raises(svc.Invalid):
        svc.add_finding(session, world["analyst"], inc.id, FindingKind.CORROBORATED, "one source", [e1.id])
    with pytest.raises(svc.Invalid):
        svc.add_finding(session, world["analyst"], inc.id, FindingKind.CONFIRMED, "ghost", [uuid.uuid4()])
    svc.add_finding(session, world["analyst"], inc.id, FindingKind.CORROBORATED, "two sources", [e1.id, e2.id])
    svc.add_finding(session, world["analyst"], inc.id, FindingKind.HYPOTHESIS, "possible phishing", unknowns=["initial vector"])


# --- actions / governance ---
def l2(s, w, key="k1", requester="agent"):
    inc = new_inc(s, w)
    a = svc.request_action(s, w[requester], inc.id, kind="isolate_endpoint", level=ActionLevel.HUMAN_APPROVED,
                           params={"host": "h1"}, idempotency_key=key)
    return inc, a


def test_unapproved_execution_denied_and_audited(session, world):
    _, a = l2(session, world)
    with pytest.raises(svc.Forbidden):
        svc.execute_action(session, world["incident_commander"], a.id)
    assert session.query(AuditRecord).filter_by(action="authz.denied").count() == 1


def test_agent_cannot_approve(session, world):
    _, a = l2(session, world)
    with pytest.raises(svc.Forbidden):
        svc.approve_action(session, world["agent"], a.id)


def test_requester_cannot_self_approve(session, world):
    inc = new_inc(session, world)
    b = svc.request_action(session, world["incident_commander"], inc.id, kind="x", level=ActionLevel.HUMAN_APPROVED,
                           params={}, idempotency_key="self")
    with pytest.raises(svc.Forbidden):
        svc.approve_action(session, world["incident_commander"], b.id)


def test_l2_happy_path_dry_run(session, world):
    _, a = l2(session, world)
    svc.approve_action(session, world["approver"], a.id)
    out = svc.execute_action(session, world["incident_commander"], a.id)
    assert out.status == "executed" and out.execution_result["simulated"] is True
    assert svc.execute_action(session, world["incident_commander"], a.id).status == "executed"  # idempotent


def test_approver_cannot_execute(session, world):
    _, a = l2(session, world)
    svc.approve_action(session, world["approver"], a.id)
    with pytest.raises(svc.Forbidden):
        svc.execute_action(session, world["approver"], a.id)


def test_level01_never_executable(session, world):
    inc = new_inc(session, world)
    a = svc.request_action(session, world["agent"], inc.id, kind="prepare_plan", level=ActionLevel.PREPARE,
                           params={}, idempotency_key="prep")
    assert a.status == ActionStatus.PREPARED.value
    with pytest.raises(svc.Forbidden):
        svc.execute_action(session, world["incident_commander"], a.id)


def test_l3_needs_two_distinct_authorized_approvers(session, world):
    inc = new_inc(session, world)
    with pytest.raises(svc.Invalid):
        svc.request_action(session, world["agent"], inc.id, kind="terminate_cluster", level=ActionLevel.HIGH_IMPACT,
                           params={}, idempotency_key="l3a")
    a = svc.request_action(session, world["agent"], inc.id, kind="terminate_cluster", level=ActionLevel.HIGH_IMPACT,
                           params={}, idempotency_key="l3", rollback_plan="restore from snapshot")
    with pytest.raises(svc.Forbidden):  # approver role not authorized for L3
        svc.approve_action(session, world["approver"], a.id)
    svc.approve_action(session, world["incident_commander"], a.id)
    assert session.get(ActionRequest, a.id).status == "pending_approval"
    with pytest.raises(svc.Conflict):  # same person twice
        svc.approve_action(session, world["incident_commander"], a.id)
    svc.approve_action(session, world["commander2"], a.id)
    assert session.get(ActionRequest, a.id).status == "approved"


def test_rejection_blocks_execution(session, world):
    _, a = l2(session, world)
    svc.approve_action(session, world["approver"], a.id, approve=False, comment="too risky")
    with pytest.raises(svc.Forbidden):
        svc.execute_action(session, world["incident_commander"], a.id)


def test_approval_expiry(session, world):
    _, a = l2(session, world)
    a.expires_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)
    session.commit()
    with pytest.raises(svc.Conflict):
        svc.approve_action(session, world["approver"], a.id)
    assert session.get(ActionRequest, a.id).status == "expired"


def test_request_idempotency(session, world):
    inc = new_inc(session, world)
    kw = dict(kind="block_ip", level=ActionLevel.HUMAN_APPROVED, params={"ip": "203.0.113.9"}, idempotency_key="same")
    a = svc.request_action(session, world["agent"], inc.id, **kw)
    b = svc.request_action(session, world["agent"], inc.id, **kw)
    assert a.id == b.id and session.query(ActionRequest).count() == 1


# --- tenant isolation ---
def test_tenant_isolation(session, world):
    inc = new_inc(session, world)
    e = ev(session, world, inc)
    for call in (
        lambda: svc.get_incident(session, world["other_admin"], inc.id),
        lambda: svc.add_evidence(session, world["other_admin"], inc.id, source_system="x", source_event_id="1",
                                 event_type="t", affected_entity="e", event_ts=TS, raw={}, raw_ref="r"),
        lambda: svc.transition(session, world["other_admin"], inc.id, Stage.TRIAGE),
    ):
        with pytest.raises(svc.NotFound):
            call()
    a = svc.request_action(session, world["agent"], inc.id, kind="x", level=ActionLevel.HUMAN_APPROVED,
                           params={}, idempotency_key="t")
    with pytest.raises(svc.NotFound):
        svc.approve_action(session, world["other_admin"], a.id)
    assert audit.verify_chain(session, world["other_org"].id)["records_checked"] == 0


# --- audit ---
def test_audit_chain_ok_and_tamper_detected(session, world):
    inc = new_inc(session, world)
    ev(session, world, inc)
    res = audit.verify_chain(session, world["org"].id)
    assert res["ok"] and res["records_checked"] >= 2
    session.execute(text("UPDATE audit_records SET action='incident.hacked' WHERE id=1"))
    session.commit()
    assert audit.verify_chain(session, world["org"].id)["ok"] is False


def test_audit_rows_immutable_via_orm(session, world):
    new_inc(session, world)
    r = session.query(AuditRecord).first()
    r.action = "x"
    with pytest.raises(PermissionError):
        session.commit()
    session.rollback()
