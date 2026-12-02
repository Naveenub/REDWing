import uuid

import pytest

from app import inspection as ins
from app import remediation as rem
from app import services as svc
from app.domain import audit
from app.domain.inspection_catalog import CATALOG
from app.models import RemediationAction
from tests.agent_helpers import add_ev, scenario
from tests.test_core import declared


def mk(s, w, category="identity", checks=None):
    inc, ids = scenario(s, w)
    i = ins.create_inspection(s, w["incident_commander"], inc.id, category, w["analyst"].id, checks)
    return inc, ids, i


def attest(s, w, inc, category, check, result, eid=None, by="analyst"):
    return svc.add_evidence(s, w[by], inc.id, source_system="posture-scanner", source_event_id=eid or f"{check}-{result}-{uuid.uuid4().hex[:6]}",
                            event_type=f"inspect.{category}.{check}.{result}", affected_entity="user:jdoe",
                            event_ts=__import__("tests.conftest", fromlist=["TS"]).TS, raw={"check": check, "r": result},
                            raw_ref="scanner://x", synthetic=True)


def test_create_rules(session, world):
    inc, _ = scenario(session, world)
    cmd, an = world["incident_commander"], world["analyst"]
    with pytest.raises(svc.Forbidden):
        ins.create_inspection(session, an, inc.id, "identity", an.id)
    with pytest.raises(svc.Invalid):
        ins.create_inspection(session, cmd, inc.id, "astrology", an.id)
    with pytest.raises(svc.Invalid):
        ins.create_inspection(session, cmd, inc.id, "identity", world["agent"].id)  # owner must be human
    with pytest.raises(svc.Invalid):
        ins.create_inspection(session, cmd, inc.id, "identity", an.id, checks=["not_a_check"])
    i = ins.create_inspection(session, cmd, inc.id, "identity", an.id)
    assert i.scope["checks"] == CATALOG["identity"] and len(CATALOG) == 7


def test_no_telemetry_is_inconclusive_never_clean(session, world):
    _, _, i = mk(session, world)
    out = ins.run_inspection(session, world["agent"], i.id)
    assert out.verification_status == "inconclusive" and out.failed_checks == []
    assert all(c["status"] == "inconclusive" for c in out.checks)
    assert len(out.residual_risks) == len(CATALOG["identity"])
    assert out.recommended_actions and all("collect telemetry" in a for a in out.recommended_actions)


def test_pass_fail_latest_and_staleness(session, world):
    inc, _ = scenario(session, world)
    old = attest(session, world, inc, "identity", "mfa_auth_policies", "pass", "pre")  # before the inspection exists
    i = ins.create_inspection(session, world["incident_commander"], inc.id, "identity", world["analyst"].id,
                              checks=["mfa_auth_policies", "active_sessions_tokens", "credential_rotation_verified"])
    attest(session, world, inc, "identity", "active_sessions_tokens", "pass")
    attest(session, world, inc, "identity", "credential_rotation_verified", "fail")
    attest(session, world, inc, "identity", "credential_rotation_verified", "pass")  # same ts: failure wins
    out = ins.run_inspection(session, world["analyst"], i.id)
    by = {c["check"]: c for c in out.checks}
    assert by["active_sessions_tokens"]["status"] == "passed"
    assert by["credential_rotation_verified"]["status"] == "failed"
    assert by["mfa_auth_policies"]["status"] == "inconclusive" and "predates" in by["mfa_auth_policies"]["detail"]
    assert out.verification_status == "issues_found" and out.failed_checks == ["credential_rotation_verified"]
    assert str(old.id) in by["mfa_auth_policies"]["evidence_ids"]


def test_clean_within_scope_requires_every_check_fresh_pass(session, world):
    inc, _ = scenario(session, world)
    i = ins.create_inspection(session, world["incident_commander"], inc.id, "network", world["analyst"].id,
                              checks=["dns_activity", "suspicious_outbound"])
    attest(session, world, inc, "network", "dns_activity", "pass")
    assert ins.run_inspection(session, world["analyst"], i.id).verification_status == "inconclusive"
    attest(session, world, inc, "network", "suspicious_outbound", "pass")
    out = ins.run_inspection(session, world["analyst"], i.id)  # re-run re-evaluates
    assert out.verification_status == "clean_within_scope" and out.residual_risks == []
    assert len(out.evidence_reviewed) == 2


def test_completion_rules(session, world):
    inc, _, i = mk(session, world)
    an, cmd = world["analyst"], world["incident_commander"]
    with pytest.raises(svc.Conflict):
        ins.complete_inspection(session, an, i.id)  # not run yet
    ins.run_inspection(session, world["agent"], i.id)
    with pytest.raises(svc.Forbidden):
        ins.complete_inspection(session, world["agent"], i.id)  # humans only
    from tests.conftest import make_user
    from app.domain.enums import Role
    other = make_user(session, world["org"], Role.ANALYST, "a9@acme.test")
    with pytest.raises(svc.Forbidden):
        ins.complete_inspection(session, other, i.id)  # not owner
    assert ins.complete_inspection(session, an, i.id).status == "completed"
    with pytest.raises(svc.Conflict):
        ins.run_inspection(session, an, i.id)
    with pytest.raises(svc.Conflict):
        ins.mark_incomplete(session, cmd, i.id, "long enough justification text")


def test_incomplete_requires_independent_justification(session, world):
    _, _, i = mk(session, world)
    with pytest.raises(svc.Forbidden):
        ins.mark_incomplete(session, world["analyst"], i.id, "long enough justification text")
    with pytest.raises(svc.Invalid):
        ins.mark_incomplete(session, world["incident_commander"], i.id, "short")
    out = ins.mark_incomplete(session, world["incident_commander"], i.id, "EDR agent not deployed on these hosts")
    assert out.status == "incomplete_justified" and out.justified_by == world["incident_commander"].id


def test_closure_gate(session, world):
    inc = declared(session, world)
    cmd = world["incident_commander"]
    key = "post_incident_inspection_done_or_justified"
    with pytest.raises(svc.Conflict, match="no post-incident inspection"):
        svc.set_closure_check(session, cmd, inc.id, key, True)
    i = ins.create_inspection(session, cmd, inc.id, "endpoint", world["analyst"].id)
    with pytest.raises(svc.Conflict, match="outstanding"):
        svc.set_closure_check(session, cmd, inc.id, key, True)
    ins.run_inspection(session, world["analyst"], i.id)
    ins.complete_inspection(session, world["analyst"], i.id)
    assert svc.set_closure_check(session, cmd, inc.id, key, True).closure_checklist[key] is True
    svc.set_closure_check(session, cmd, inc.id, key, False)  # unsetting never needs the gate


def test_actions_from_inspection_idempotent_and_mapped(session, world):
    inc, _ = scenario(session, world)
    i = ins.create_inspection(session, world["incident_commander"], inc.id, "cloud_container", world["analyst"].id,
                              checks=["admission_policies", "unauthorized_workloads", "cloud_audit_events"])
    attest(session, world, inc, "cloud_container", "admission_policies", "fail")
    attest(session, world, inc, "cloud_container", "cloud_audit_events", "pass")
    with pytest.raises(svc.Conflict):
        ins.actions_from_inspection(session, world["incident_commander"], i.id)
    ins.run_inspection(session, world["analyst"], i.id)
    acts = ins.actions_from_inspection(session, world["incident_commander"], i.id)
    assert {a.category for a in acts} == {"cloud_security_improvement", "logging_monitoring_improvement"}
    assert len(acts) == 2 and all(a.auto_generated and a.priority_provisional for a in acts)
    assert ins.actions_from_inspection(session, world["incident_commander"], i.id) == []
    assert session.query(RemediationAction).count() == 2


def test_data_exposure_rules(session, world):
    inc, ids = scenario(session, world)
    cmd = world["incident_commander"]
    i = ins.create_inspection(session, cmd, inc.id, "data_protection", world["analyst"].id)
    ident = ins.create_inspection(session, cmd, inc.id, "identity", world["analyst"].id)
    with pytest.raises(svc.Invalid):
        ins.set_data_exposure(session, cmd, ident.id, "confirmed", [ids["okta"]])  # wrong category
    with pytest.raises(svc.Invalid):
        ins.set_data_exposure(session, cmd, i.id, "confirmed", [])  # no evidence
    with pytest.raises(svc.Invalid):
        ins.set_data_exposure(session, cmd, i.id, "confirmed", [uuid.uuid4()])
    with pytest.raises(svc.Invalid):
        ins.set_data_exposure(session, cmd, i.id, "maybe", [ids["okta"]])
    run = ins.run_inspection(session, cmd, i.id)
    assert "data exposure not yet determined" in run.residual_risks
    assert ins.set_data_exposure(session, cmd, i.id, "suspected", [ids["okta"]]).data_exposure == "suspected"
    assert i.data_exposure == "suspected"


def test_tenant_isolation_and_audit(session, world):
    inc, _, i = mk(session, world)
    o = world["other_admin"]
    for call in (lambda: ins.get_inspection(session, o, i.id), lambda: ins.run_inspection(session, o, i.id),
                 lambda: ins.create_inspection(session, o, inc.id, "identity", o.id),
                 lambda: ins.mark_incomplete(session, o, i.id, "long enough justification")):
        with pytest.raises(svc.NotFound):
            call()
    ins.run_inspection(session, world["agent"], i.id)
    assert audit.verify_chain(session, world["org"].id)["ok"]
