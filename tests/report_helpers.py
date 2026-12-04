import datetime as dt

from app import coordination as co
from app import hunting, lessons, rca
from app import inspection as ins
from app import remediation as rem
from app import services as svc
from app.domain.enums import ActionLevel, FindingKind, Stage
from app.domain.remediation_rules import Priority
from tests.agent_helpers import scenario
from tests.conftest import TS
from tests.test_inspection import attest
from tests.test_remediation import F_HIGH, to_pending_verification, verification_evidence

FUTURE = lambda days=30: dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)  # noqa: E731


def rich(s, w, tag="1"):
    """SYNTHETIC incident touching every subsystem: containment, inspections, hunt, approved RCA, remediation, lessons."""
    inc, ids = scenario(s, w)
    cmd, an, ap, adm, ag, c2 = (w[k] for k in ("incident_commander", "analyst", "approver", "security_admin", "agent", "commander2"))
    svc.assign_commander(s, cmd, inc.id, cmd.id)
    for who, st in ((an, Stage.TRIAGE), (cmd, Stage.DECLARED), (cmd, Stage.INVESTIGATING), (cmd, Stage.CONTAINMENT_PLANNED)):
        svc.transition(s, who, inc.id, st)
    svc.add_finding(s, an, inc.id, FindingKind.CORROBORATED, "jdoe active in two sources", [ids["okta"], ids["aws"]])
    svc.add_finding(s, an, inc.id, FindingKind.HYPOTHESIS, "possible phishing", unknowns=["initial vector"])
    act = svc.request_action(s, ag, inc.id, kind="revoke_sessions", level=ActionLevel.HUMAN_APPROVED, params={"user": "jdoe"}, idempotency_key=f"rich-{tag}")
    svc.approve_action(s, ap, act.id)
    svc.execute_action(s, cmd, act.id)
    svc.transition(s, cmd, inc.id, Stage.CONTAINING)
    ws = co.create_workstream(s, cmd, inc.id, "Identity", "contain jdoe", an.id)
    co.create_task(s, cmd, ws.id, "Review sign-ins", an.id)
    co.record_decision(s, cmd, inc.id, "Revoke sessions", "revoke", "active takeover indicators", ["monitor", "revoke"], [ids["okta"]])
    i1 = ins.create_inspection(s, cmd, inc.id, "identity", an.id, ["mfa_auth_policies", "active_sessions_tokens", "credential_rotation_verified"])
    attest(s, w, inc, "identity", "mfa_auth_policies", "pass")
    attest(s, w, inc, "identity", "active_sessions_tokens", "fail")
    ins.run_inspection(s, an, i1.id)
    ins.complete_inspection(s, an, i1.id)
    i2 = ins.create_inspection(s, cmd, inc.id, "data_protection", an.id, ["data_access_exfiltration"])
    ins.set_data_exposure(s, cmd, i2.id, "suspected", [ids["aws"]])
    ins.run_inspection(s, an, i2.id)
    ins.complete_inspection(s, an, i2.id)
    h = hunting.create_hunt(s, an, inc.id, [{"type": "ip", "value": "203.0.113.66"}], TS - dt.timedelta(days=1), TS + dt.timedelta(days=30), ["okta", "dns-resolver"])
    hunting.run_hunt(s, ag, h.id)
    r = rca.create_rca(s, an, inc.id, "synthetic RCA")
    rca.set_content(s, an, r.id, causes=[
        {"kind": "root_cause", "statement": "stolen session token reused from new ASN", "evidence_ids": [str(ids["okta"])],
         "causal_basis": "direct_evidence", "mitre_techniques": ["T1078"], "theme": "stolen-session-token"},
        {"kind": "detection_gap", "statement": "no alert on impossible-travel sign-ins", "evidence_ids": [str(ids["okta"])],
         "causal_basis": "analyst_judgment", "control": "identity anomaly detection"}],
        attack_chain=[{"phase": "initial_access", "statement": "valid account used from new ASN", "evidence_ids": [str(ids["okta"])], "mitre_techniques": ["T1078"]}])
    rca.review(s, cmd, r.id)
    rca.approve(s, adm, r.id)
    acts = rem.generate_from_findings(s, ag, inc.id)
    to_pending_verification(s, w, acts[0])
    ev = verification_evidence(s, w, inc, "rich-v")
    rem.record_verification(s, c2, acts[0].id, [{"name": "ok", "passed": True, "evidence_ids": [ev.id]}])
    inc_obj = svc.get_incident(s, cmd, inc.id)
    extra = rem.create_action(s, cmd, inc.id, title="Retire legacy VPN", description="d", category=rem.Category.NETWORK,
                              business_justification="legacy exposure", owner_id=an.id, due_at=FUTURE(10))
    rem.accept_risk(s, ap, extra.id, risk_owner_id=an.id, justification="retire Q3", compensating_controls=["geo-fence"], review_at=FUTURE(60))
    rem.create_action(s, cmd, inc.id, title="Rotate break-glass credentials", description="d", category=rem.Category.IDENTITY,
                      business_justification="credential hygiene", owner_id=an.id, due_at=FUTURE(-3))  # unresolved and overdue
    lessons.record_lesson(s, an, inc.id, "detection", "worked_well", "EDR alert fired within minutes", [ids["edr"]])
    lessons.record_lesson(s, an, inc.id, "communication", "needs_improvement", "stakeholder updates were late")
    lessons.create_improvement(s, cmd, inc.id, type="telemetry", title="Add DNS resolver telemetry", description="hunt had no DNS events",
                               owner_id=an.id, priority=Priority.HIGH, target_date=FUTURE(45), theme="telemetry:source:dns-resolver",
                               source_refs={"hunt_ids": [str(h.id)]})
    co.initiate_handoff(s, cmd, inc.id, w["commander2"].id, "shift change")
    return inc, ids
