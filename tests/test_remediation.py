import datetime as dt
import uuid

import pytest

from app import remediation as rem
from app import services as svc
from app.domain import audit
from app.domain.enums import ActionLevel, FindingKind, Stage
from app.domain.lifecycle import CLOSURE_CHECKS
from app.domain.remediation_rules import Category, Factors, Priority, RStatus, compute_priority
from app.models import ActionVerification, AuditRecord, RemediationAction, RiskAcceptance
from tests.agent_helpers import scenario
from tests.conftest import HIGH, TS
from tests.test_core import declared

F_CRIT = Factors(risk_reduction=3, business_impact=3, exploitability=3, exposure=3, asset_criticality=3,
                 recurrence_likelihood=3, regulatory_implications=3, implementation_complexity=2)
F_HIGH = Factors(risk_reduction=2, business_impact=2, exploitability=2, exposure=2, asset_criticality=2,
                 recurrence_likelihood=2, regulatory_implications=1)  # score 33 -> HIGH
F_LOW = Factors(risk_reduction=0, business_impact=0, exploitability=0, exposure=0, asset_criticality=0,
                recurrence_likelihood=0, regulatory_implications=0)
FUTURE = lambda days=30: dt.datetime.now(dt.timezone.utc)  dt.timedelta(days=days)  # noqa: E731


def seed(s, w):
    """SYNTHETIC incident with a corroborated, a confirmed and a hypothesis finding."""
    inc, ids = scenario(s, w)
    a = w["analyst"]
    svc.add_finding(s, a, inc.id, FindingKind.CORROBORATED, "jdoe active in two sources", [ids["okta"], ids["aws"]])
    svc.add_finding(s, a, inc.id, FindingKind.CONFIRMED, "ws-17 beaconing confirmed", [ids["edr"]])
    svc.add_finding(s, a, inc.id, FindingKind.HYPOTHESIS, "maybe phishing", unknowns=["vector"])
    return inc, ids


def generated(s, w):
    inc, ids = seed(s, w)
    acts = rem.generate_from_findings(s, w["agent"], inc.id)
    return inc, ids, acts


def verification_evidence(s, w, inc, eid="v1", by="commander2"):
    return svc.add_evidence(s, w[by], inc.id, source_system="scanner", source_event_id=eid, event_type="scan.pass",
                            affected_entity="user:jdoe", event_ts=TS, raw={"result": "ok", "id": eid},
                            raw_ref=f"scanner://{eid}", synthetic=True)


def to_pending_verification(s, w, act, factors=F_HIGH):
    cmd, an, ap = w["incident_commander"], w["analyst"], w["approver"]
    rem.assess_priority(s, cmd, act.id, factors)
    rem.assign(s, cmd, act.id, an.id, due_at=FUTURE(7), responsible_team="IAM", approver_id=ap.id)
    rem.update_plan(s, an, act.id, implementation_plan="revoke sessions, rotate keys",
                    acceptance_criteria="no active sessions older than rotation", verification_procedure="query sessions")
    rem.transition(s, an, act.id, RStatus.PENDING_APPROVAL)
    rem.approve_plan(s, ap, act.id)
    rem.mark_implemented(s, an, act.id, [{"ref": "CHG-1001", "note": "rotation done"}])
    return rem.transition(s, an, act.id, RStatus.PENDING_VERIFICATION)


# ---------------------------------------------------------------- generation / priority
def test_generation_covers_material_findings_only_and_is_idempotent(session, world):
    inc, ids, acts = generated(session, world)
    assert len(acts) == 2 and all(a.auto_generated and a.status == "open" and a.owner_id is None for a in acts)
    assert all(a.priority_provisional and a.priority == Priority.HIGH for a in acts)  # SEV1 -> provisional HIGH
    assert {a.finding_id for a in acts} == {f.id for f in session.query(__import__("app.models", fromlist=["Finding"]).Finding)
                                           if f.kind in ("confirmed", "corroborated")}
    assert acts[0].evidence_ids and acts[0].created_by == world["agent"].id
    assert rem.generate_from_findings(session, world["agent"], inc.id) == []
    assert session.query(RemediationAction).count() == 2


def test_priority_scoring_and_floors():
    assert compute_priority(F_CRIT)[0] == Priority.CRITICAL
    assert compute_priority(F_HIGH)[0] == Priority.HIGH
    assert compute_priority(F_LOW)[0] == Priority.LOW
    reg = F_LOW.model_copy(update={"regulatory_implications": 3})
    p, _, why = compute_priority(reg)
    assert p == Priority.HIGH and why["floors_applied"]
    asset = F_LOW.model_copy(update={"asset_criticality": 3, "exploitability": 3})
    assert compute_priority(asset)[0] == Priority.HIGH
    cx = F_HIGH.model_copy(update={"implementation_complexity": 3})
    assert compute_priority(cx)[0] == compute_priority(F_HIGH)[0]  # complexity never lowers priority


def test_provisional_never_critical_until_human_assesses(session, world):
    _, _, acts = generated(session, world)
    assert all(a.priority != Priority.CRITICAL for a in acts)
    with pytest.raises(svc.Forbidden):
        rem.assess_priority(session, world["viewer"], acts[0].id, F_CRIT)
    a = rem.assess_priority(session, world["incident_commander"], acts[0].id, F_CRIT)
    assert a.priority == Priority.CRITICAL and not a.priority_provisional and a.score == 51


def test_agent_cannot_assign_or_own(session, world):
    inc, _, acts = generated(session, world)
    with pytest.raises(svc.Forbidden):
        rem.create_action(session, world["agent"], inc.id, title="x", description="d", category=Category.PROCESS,
                          business_justification="j", owner_id=world["analyst"].id)
    with pytest.raises(svc.Forbidden):
        rem.assign(session, world["agent"], acts[0].id, world["analyst"].id)
    with pytest.raises(svc.Forbidden):
        rem.assign(session, world["analyst"], acts[0].id, world["analyst"].id)
    with pytest.raises(svc.Invalid):
        rem.assign(session, world["incident_commander"], acts[0].id, world["agent"].id)
    with pytest.raises(svc.Invalid):
        rem.assign(session, world["incident_commander"], acts[0].id, world["analyst"].id,
                   approver_id=world["analyst"].id)  # approver must hold an approving role
    a = rem.assign(session, world["incident_commander"], acts[0].id, world["analyst"].id)
    assert a.status == "assigned"


# ---------------------------------------------------------------- plan approval / dependencies
def test_high_priority_needs_approved_plan_and_independent_approver(session, world):
    _, _, acts = generated(session, world)
    a = acts[0]
    cmd, an, ap = world["incident_commander"], world["analyst"], world["approver"]
    rem.assess_priority(session, cmd, a.id, F_HIGH)
    rem.assign(session, cmd, a.id, an.id, due_at=FUTURE(5), approver_id=ap.id)
    with pytest.raises(svc.Conflict):
        rem.transition(session, an, a.id, RStatus.IN_PROGRESS)
    with pytest.raises(svc.Conflict):
        rem.transition(session, an, a.id, RStatus.PENDING_APPROVAL)  # no plan yet
    rem.update_plan(session, an, a.id, implementation_plan="do it")
    rem.transition(session, an, a.id, RStatus.PENDING_APPROVAL)
    with pytest.raises(svc.Forbidden):
        rem.approve_plan(session, an, a.id)  # owner (and not approver role)
    with pytest.raises(svc.Forbidden):
        rem.approve_plan(session, world["approver2"], a.id)  # not the designated approver
    rem.update_plan(session, an, a.id, implementation_plan="do it better")  # edit voids the request
    assert session.get(RemediationAction, a.id).status == "assigned"
    rem.transition(session, an, a.id, RStatus.PENDING_APPROVAL)
    assert rem.approve_plan(session, ap, a.id, approve=False, comment="more detail").status == "assigned"
    rem.transition(session, an, a.id, RStatus.PENDING_APPROVAL)
    assert rem.approve_plan(session, ap, a.id).status == "in_progress"


def test_medium_priority_skips_plan_approval(session, world):
    _, _, acts = generated(session, world)
    cmd, an = world["incident_commander"], world["analyst"]
    medium = F_LOW.model_copy(update={"risk_reduction": 3, "exploitability": 2, "exposure": 1, "business_impact": 1})
    assert compute_priority(medium)[0] == Priority.MEDIUM
    rem.assess_priority(session, cmd, acts[0].id, medium)
    rem.assign(session, cmd, acts[0].id, an.id)
    assert rem.transition(session, an, acts[0].id, RStatus.IN_PROGRESS).status == "in_progress"


def test_dependencies_cycle_and_ordering(session, world):
    _, _, acts = generated(session, world)
    a, b = acts
    cmd, an = world["incident_commander"], world["analyst"]
    for x in (a, b):
        rem.assess_priority(session, cmd, x.id, F_LOW)
        rem.assign(session, cmd, x.id, an.id)
    with pytest.raises(svc.Invalid):
        rem.set_dependencies(session, cmd, a.id, [a.id])
    rem.set_dependencies(session, cmd, a.id, [b.id])
    with pytest.raises(svc.Invalid):
        rem.set_dependencies(session, cmd, b.id, [a.id])  # cycle
    with pytest.raises(svc.Invalid):
        rem.set_dependencies(session, cmd, a.id, [uuid.uuid4()])
    with pytest.raises(svc.Conflict):
        rem.transition(session, an, a.id, RStatus.IN_PROGRESS)  # b unresolved
    rem.transition(session, an, b.id, RStatus.IN_PROGRESS)
    rem.mark_implemented(session, an, b.id, [{"ref": "CHG-9"}])
    rem.update_plan(session, an, b.id, acceptance_criteria="c", verification_procedure="p")
    rem.transition(session, an, b.id, RStatus.PENDING_VERIFICATION)
    ev = verification_evidence(session, world, svc.get_incident(session, an, a.incident_id))
    rem.record_verification(session, world["approver2"], b.id, [{"name": "c", "passed": True, "evidence_ids": [ev.id]}])
    assert rem.transition(session, an, a.id, RStatus.IN_PROGRESS).status == "in_progress"


# ---------------------------------------------------------------- implemented != verified != closed
def test_implementation_is_not_verification_or_closure(session, world):
    inc, _, acts = generated(session, world)
    a = acts[0]
    cmd, an = world["incident_commander"], world["analyst"]
    to_pending_verification(session, world, a)
    assert session.get(RemediationAction, a.id).status == "pending_verification"
    for target in (RStatus.VERIFIED, RStatus.CLOSED, RStatus.RISK_ACCEPTED, RStatus.IMPLEMENTED):
        with pytest.raises(svc.Conflict):
            rem.transition(session, cmd, a.id, target)  # no side door
    with pytest.raises(svc.Conflict):
        rem.close_action(session, cmd, a.id)  # not verified
    with pytest.raises(svc.Forbidden):
        rem.mark_implemented(session, world["agent"], a.id, [{"ref": "x"}])


def test_implement_requires_evidence_and_owner(session, world):
    _, _, acts = generated(session, world)
    a = acts[0]
    cmd, an = world["incident_commander"], world["analyst"]
    rem.assess_priority(session, cmd, a.id, F_LOW)
    rem.assign(session, cmd, a.id, an.id)
    rem.transition(session, an, a.id, RStatus.IN_PROGRESS)
    with pytest.raises(svc.Invalid):
        rem.mark_implemented(session, an, a.id, [])
    with pytest.raises(svc.Invalid):
        rem.mark_implemented(session, an, a.id, [{"ref": "  "}])
    from tests.conftest import make_user
    from app.domain.enums import Role
    other = make_user(session, world["org"], Role.ANALYST, "a3@acme.test")
    with pytest.raises(svc.Forbidden):
        rem.mark_implemented(session, other, a.id, [{"ref": "x"}])


# ---------------------------------------------------------------- verification
def test_verification_independence_and_evidence_rules(session, world):
    inc, _, acts = generated(session, world)
    a = acts[0]
    an = world["analyst"]
    pre = verification_evidence(session, world, inc, "pre")  # collected BEFORE implementation
    to_pending_verification(session, world, a)
    own = svc.add_evidence(session, an, inc.id, source_system="scanner", source_event_id="own", event_type="scan.pass",
                           affected_entity="user:jdoe", event_ts=TS, raw={"x": 1}, raw_ref="scanner://own", synthetic=True)
    good = verification_evidence(session, world, inc, "good")
    chk = lambda ids: [{"name": "sessions revoked", "passed": True, "evidence_ids": ids}]  # noqa: E731
    with pytest.raises(svc.Forbidden):
        rem.record_verification(session, an, a.id, chk([good.id]))  # owner
    with pytest.raises(svc.Forbidden):
        rem.record_verification(session, world["agent"], a.id, chk([good.id]))  # creator (agent generated it)
    with pytest.raises(svc.Invalid):
        rem.record_verification(session, world["commander2"], a.id, [])
    with pytest.raises(svc.Invalid):
        rem.record_verification(session, world["commander2"], a.id, chk([]))  # pass with no evidence
    with pytest.raises(svc.Invalid):
        rem.record_verification(session, world["commander2"], a.id, chk([uuid.uuid4()]))
    with pytest.raises(svc.Invalid):
        rem.record_verification(session, world["commander2"], a.id, chk([pre.id]))  # stale
    with pytest.raises(svc.Invalid):
        rem.record_verification(session, world["commander2"], a.id, chk([own.id]))  # owner-supplied
    assert session.query(ActionVerification).count() == 0 and session.get(RemediationAction, a.id).status == "pending_verification"
    out = rem.record_verification(session, world["commander2"], a.id, chk([good.id]))
    assert out.status == "verified" and out.verified_at
    assert session.query(ActionVerification).one().passed is True


def test_independent_agent_verifier_allowed(session, world):
    from tests.conftest import make_user
    from app.domain.enums import Role
    inc, _, acts = generated(session, world)
    to_pending_verification(session, world, acts[0])
    ev = verification_evidence(session, world, inc)
    verifier_agent = make_user(session, world["org"], Role.AGENT, "verifier-agent@acme.test")
    out = rem.record_verification(session, verifier_agent, acts[0].id,
                                  [{"name": "check", "passed": True, "evidence_ids": [ev.id]}])
    assert out.status == "verified"


def test_failed_verification_reopens_and_escalates(session, world):
    inc, _, acts = generated(session, world)
    a = acts[0]
    to_pending_verification(session, world, a)
    with pytest.raises(svc.Invalid):
        rem.record_verification(session, world["commander2"], a.id, [{"name": "x", "passed": False}])  # no detail
    out = rem.record_verification(session, world["commander2"], a.id,
                                  [{"name": "sessions revoked", "passed": False, "detail": "3 sessions still active"}])
    assert out.status == "reopened" and out.escalation_count == 1 and out.escalated_at
    assert session.query(AuditRecord).filter_by(action="remediation.verification_failed").count() == 1
    assert session.query(ActionVerification).one().passed is False
    with pytest.raises(svc.Conflict):
        rem.close_action(session, world["incident_commander"], a.id)
    ver = session.query(ActionVerification).one()
    ver.passed = True
    with pytest.raises(PermissionError):
        session.commit()
    session.rollback()


def test_full_cycle_close_and_metrics(session, world):
    inc, _, acts = generated(session, world)
    a = acts[0]
    to_pending_verification(session, world, a)
    ev = verification_evidence(session, world, inc)
    rem.record_verification(session, world["commander2"], a.id, [{"name": "ok", "passed": True, "evidence_ids": [ev.id]}])
    with pytest.raises(svc.Forbidden):
        rem.close_action(session, world["analyst"], a.id)  # owner, lacks role
    with pytest.raises(svc.Forbidden):
        rem.close_action(session, world["viewer"], a.id)
    closed = rem.close_action(session, world["approver2"], a.id, "validated")
    assert closed.status == "closed" and closed.closure_approved_by == world["approver2"].id
    m = rem.metrics(session, world["incident_commander"])
    assert m["total"] == 2 and m["verified_or_closed"] == 1 and m["by_status"] == {"closed": 1, "open": 1}
    assert m["completion_rate"] == 0.5 and m["avg_seconds_to_verified"] > 0 and m["includes_synthetic"] is True
    r = rem.reopen(session, world["incident_commander"], a.id, "new IOC")
    assert r.status == "reopened" and r.closure_approved_by is None
    with pytest.raises(svc.Forbidden):
        rem.reopen(session, world["analyst"], a.id, "x")
    assert audit.verify_chain(session, world["org"].id)["ok"]


# ---------------------------------------------------------------- risk acceptance
def test_risk_acceptance_rules_and_expiry(session, world):
    _, _, acts = generated(session, world)
    a = acts[0]
    ap, an = world["approver"], world["analyst"]
    base = dict(risk_owner_id=an.id, justification="legacy system, retire Q3", compensating_controls=["network isolation"])
    with pytest.raises(svc.Forbidden):
        rem.accept_risk(session, world["analyst"], a.id, review_at=FUTURE(), **base)
    with pytest.raises(svc.Invalid):
        rem.accept_risk(session, ap, a.id, review_at=FUTURE(), **{**base, "compensating_controls": ["  "]})
    with pytest.raises(svc.Invalid):
        rem.accept_risk(session, ap, a.id, review_at=FUTURE(), **{**base, "justification": ""})
    with pytest.raises(svc.Invalid):
        rem.accept_risk(session, ap, a.id, review_at=FUTURE(-1), **base)
    with pytest.raises(svc.Invalid):
        rem.accept_risk(session, ap, a.id, review_at=FUTURE(400), **base)
    with pytest.raises(svc.Invalid):
        rem.accept_risk(session, ap, a.id, review_at=FUTURE(), **{**base, "risk_owner_id": world["agent"].id})
    with pytest.raises(svc.Forbidden):
        rem.accept_risk(session, ap, a.id, review_at=FUTURE(), **{**base, "risk_owner_id": ap.id})  # self-approval
    out = rem.accept_risk(session, ap, a.id, review_at=FUTURE(30), **base)
    assert out.status == "risk_accepted" and session.query(RiskAcceptance).one().status == "active"
    assert rem.sweep_risk_acceptances(session, world["incident_commander"], FUTURE(10)) == []
    with pytest.raises(svc.Forbidden):
        rem.sweep_risk_acceptances(session, world["analyst"])
    assert rem.sweep_risk_acceptances(session, world["incident_commander"], FUTURE(31)) == [a.id]
    assert session.get(RemediationAction, a.id).status == "reopened"
    assert session.query(RiskAcceptance).one().status == "expired"
    assert session.query(AuditRecord).filter_by(action="remediation.risk_acceptance_expired").count() == 1


def test_critical_risk_acceptance_needs_admin(session, world):
    _, _, acts = generated(session, world)
    rem.assess_priority(session, world["incident_commander"], acts[0].id, F_CRIT)
    kw = dict(risk_owner_id=world["analyst"].id, justification="j", compensating_controls=["c"], review_at=FUTURE())
    with pytest.raises(svc.Forbidden):
        rem.accept_risk(session, world["approver"], acts[0].id, **kw)
    with pytest.raises(svc.Forbidden):
        rem.accept_risk(session, world["incident_commander"], acts[0].id, **kw)
    assert rem.accept_risk(session, world["security_admin"], acts[0].id, **kw).status == "risk_accepted"
    with pytest.raises(svc.Conflict):
        rem.accept_risk(session, world["security_admin"], acts[0].id, **kw)


# ---------------------------------------------------------------- escalation, roadmap, closure
def test_overdue_critical_escalation_with_cooldown(session, world):
    _, _, acts = generated(session, world)
    cmd, an = world["incident_commander"], world["analyst"]
    rem.assess_priority(session, cmd, acts[0].id, F_CRIT)
    rem.assign(session, cmd, acts[0].id, an.id, due_at=FUTURE(-2))
    rem.assess_priority(session, cmd, acts[1].id, F_HIGH)
    rem.assign(session, cmd, acts[1].id, an.id, due_at=FUTURE(-2))
    with pytest.raises(svc.Forbidden):
        rem.escalate_overdue(session, an)
    assert rem.escalate_overdue(session, cmd) == [acts[0].id]  # critical only
    assert rem.escalate_overdue(session, cmd) == []  # cooldown
    assert rem.escalate_overdue(session, cmd, at=FUTURE(0)  dt.timedelta(hours=25)) == [acts[0].id]
    assert session.get(RemediationAction, acts[0].id).escalation_count == 2


def test_roadmap_tiers_overdue_blocked_unowned(session, world):
    _, _, acts = generated(session, world)
    cmd, an = world["incident_commander"], world["analyst"]
    rem.assess_priority(session, cmd, acts[0].id, F_CRIT)
    rem.assign(session, cmd, acts[0].id, an.id, due_at=FUTURE(-1))
    rem.assess_priority(session, cmd, acts[1].id, F_LOW)
    rem.assign(session, cmd, acts[1].id, an.id)
    rem.transition(session, an, acts[1].id, RStatus.BLOCKED, "waiting on vendor")
    rm = rem.roadmap(session, cmd)
    assert [r["id"] for r in rm["critical"]] == [str(acts[0].id)] and [r["id"] for r in rm["low"]] == [str(acts[1].id)]
    assert [r["id"] for r in rm["overdue"]] == [str(acts[0].id)] and [r["id"] for r in rm["blocked"]] == [str(acts[1].id)]
    assert rm["unowned"] == []
    with pytest.raises(svc.Invalid):
        rem.transition(session, an, acts[0].id, RStatus.BLOCKED, "")  # blocking needs a reason


def test_critical_actions_block_incident_closure_until_owned_and_dated(session, world):
    inc = declared(session, world)
    cmd = world["incident_commander"]
    for st in (Stage.INVESTIGATING, Stage.CONTAINMENT_PLANNED):
        svc.transition(session, cmd, inc.id, st)
    act = svc.request_action(session, world["agent"], inc.id, kind="revoke_sessions", level=ActionLevel.HUMAN_APPROVED,
                             params={"user": "u"}, idempotency_key="cr")
    svc.approve_action(session, world["approver"], act.id)
    for st in (Stage.CONTAINING, Stage.ERADICATION, Stage.RECOVERY, Stage.VALIDATION, Stage.CLOSURE_REVIEW):
        svc.transition(session, cmd, inc.id, st)
    from tests.inspection_helpers import justify_inspection
    with pytest.raises(svc.Conflict, match="inspection"):
        svc.set_closure_check(session, cmd, inc.id, "post_incident_inspection_done_or_justified", True)
    justify_inspection(session, world, inc)      
    for k in CLOSURE_CHECKS:
        svc.set_closure_check(session, cmd, inc.id, k, True)
    r = rem.create_action(session, cmd, inc.id, title="Rotate all keys", description="d", category=Category.IDENTITY,
                          business_justification="j", factors=F_CRIT)
    with pytest.raises(svc.Conflict, match="critical remediation"):
        svc.transition(session, cmd, inc.id, Stage.CLOSED)
    rem.assign(session, cmd, r.id, world["analyst"].id, due_at=FUTURE(14))
    assert svc.transition(session, cmd, inc.id, Stage.CLOSED).stage == "closed"
    assert session.get(RemediationAction, r.id).status == "assigned"  # long-term work tracked independently


def test_tenant_isolation(session, world):
    inc, _, acts = generated(session, world)
    o = world["other_admin"]
    for call in (lambda: rem.get_action(session, o, acts[0].id),
                 lambda: rem.assign(session, o, acts[0].id, o.id),
                 lambda: rem.generate_from_findings(session, o, inc.id),
                 lambda: rem.list_actions(session, o, inc.id),
                 lambda: rem.accept_risk(session, o, acts[0].id, risk_owner_id=o.id, justification="j",
                                         compensating_controls=["c"], review_at=FUTURE())):
        with pytest.raises(svc.NotFound):
            call()
    assert rem.list_actions(session, o) == [] and rem.metrics(session, o)["total"] == 0
