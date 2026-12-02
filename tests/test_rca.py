import uuid

import pytest

from app import rca
from app import services as svc
from tests.agent_helpers import add_ev, scenario
from tests.conftest import TS


def cause(kind, ids, basis="direct_evidence", **kw):
    return {"kind": kind, "statement": "stolen session token reused from new ASN", "evidence_ids": [str(i) for i in ids],
            "causal_basis": basis, **kw}


def setup(s, w):
    inc, ids = scenario(s, w)
    return inc, ids, rca.create_rca(s, w["analyst"], inc.id, "synthetic RCA")


def test_root_cause_rules(session, world):
    inc, ids, r = setup(session, world)
    an = world["analyst"]
    with pytest.raises(svc.Invalid, match="not causation"):
        rca.set_content(session, an, r.id, causes=[cause("root_cause", [ids["okta"]], "correlation_only")])
    with pytest.raises(svc.Invalid, match="not causation"):
        rca.set_content(session, an, r.id, causes=[cause("root_cause", [ids["okta"]], "analyst_judgment")])
    with pytest.raises(svc.Invalid, match="must cite evidence"):
        rca.set_content(session, an, r.id, causes=[cause("root_cause", [])])
    with pytest.raises(svc.Invalid, match="two source systems"):
        rca.set_content(session, an, r.id, causes=[cause("root_cause", [ids["okta"]], "corroborated_sequence")])
    out = rca.set_content(session, an, r.id, causes=[
        cause("root_cause", [ids["okta"], ids["aws"]], "corroborated_sequence", mitre_techniques=["T1078.004"]),
        cause("root_cause", [ids["edr"]])])  # multiple root causes allowed
    assert out.root_cause_status == "determined" and len(out.causes) == 2


def test_unconfirmed_needs_unknowns_and_leaves_root_cause_undetermined(session, world):
    _, ids, r = setup(session, world)
    with pytest.raises(svc.Invalid, match="what is unknown"):
        rca.set_content(session, world["analyst"], r.id, causes=[cause("unconfirmed", [], "correlation_only")])
    out = rca.set_content(session, world["analyst"], r.id, causes=[
        cause("unconfirmed", [ids["okta"]], "correlation_only", unknowns=["initial vector"],
              alternatives=["phishing", "token theft from endpoint"])])
    assert out.root_cause_status == "undetermined"


def test_other_kinds_and_evidence_binding(session, world):
    inc, ids, r = setup(session, world)
    an = world["analyst"]
    with pytest.raises(svc.Invalid, match="must cite evidence"):
        rca.set_content(session, an, r.id, causes=[cause("detection_gap", [])])
    with pytest.raises(svc.Invalid, match="belong under 'unconfirmed'"):
        rca.set_content(session, an, r.id, causes=[cause("contributing_factor", [ids["okta"]], "correlation_only")])
    with pytest.raises(svc.Invalid, match="does not exist"):
        rca.set_content(session, an, r.id, causes=[cause("triggering_event", [uuid.uuid4()])])
    with pytest.raises(svc.Invalid, match="invalid structure"):
        rca.set_content(session, an, r.id, causes=[{**cause("root_cause", [ids["okta"]]), "approved": True}])
    rca.set_content(session, an, r.id, causes=[cause("detection_gap", [ids["edr"]], "analyst_judgment", control="EDR alert routing"),
                                               cause("triggering_event", [ids["okta"]])])


def test_mitre_only_with_evidence_and_valid_format(session, world):
    _, ids, r = setup(session, world)
    an = world["analyst"]
    with pytest.raises(svc.Invalid, match="evidence-backed"):
        rca.set_content(session, an, r.id, causes=[cause("unconfirmed", [], "analyst_judgment", unknowns=["x"],
                                                         mitre_techniques=["T1078"])])
    with pytest.raises(svc.Invalid, match="technique ids"):
        rca.set_content(session, an, r.id, causes=[cause("root_cause", [ids["okta"]], mitre_techniques=["1078"])])


def test_five_whys_and_attack_chain(session, world):
    _, ids, r = setup(session, world)
    an = world["analyst"]
    causes = [cause("root_cause", [ids["okta"]]), cause("detection_gap", [ids["edr"]])]
    step = lambda ev=True, spec=False: {"why": "why did X happen", "because": "because of Y", "speculative": spec,  # noqa: E731
                                         "evidence_ids": [str(ids["okta"])] if ev else []}
    with pytest.raises(svc.Invalid, match="root_cause or contributing"):
        rca.set_content(session, an, r.id, causes=causes, five_whys=[{"cause_index": 1, "steps": [step()] * 3}])
    with pytest.raises(svc.Invalid, match="between 3 and 7"):
        rca.set_content(session, an, r.id, causes=causes, five_whys=[{"cause_index": 0, "steps": [step()] * 2}])
    with pytest.raises(svc.Invalid, match="speculative"):
        rca.set_content(session, an, r.id, causes=causes, five_whys=[{"cause_index": 0, "steps": [step(), step(), step(False)]}])
    with pytest.raises(svc.Invalid, match="phase"):
        rca.set_content(session, an, r.id, causes=causes, attack_chain=[
            {"phase": "wizardry", "statement": "something happened", "evidence_ids": [str(ids["okta"])]}])
    with pytest.raises(svc.Invalid, match="invalid structure"):
        rca.set_content(session, an, r.id, causes=causes, attack_chain=[
            {"phase": "initial_access", "statement": "something happened", "evidence_ids": []}])
    out = rca.set_content(session, an, r.id, causes=causes,
                          five_whys=[{"cause_index": 0, "steps": [step(), step(), step(False, True)]}],
                          attack_chain=[{"phase": "initial_access", "statement": "valid account used from new ASN",
                                         "evidence_ids": [str(ids["okta"])], "mitre_techniques": ["T1078"]}])
    assert out.five_whys[0]["steps"][2]["speculative"] is True and out.attack_chain[0]["phase"] == "initial_access"


def test_workflow_independence_immutability_and_versions(session, world):
    inc, ids, r = setup(session, world)
    an, cmd, adm = world["analyst"], world["incident_commander"], world["security_admin"]
    with pytest.raises(svc.Invalid):
        rca.review(session, cmd, r.id)  # empty
    rca.set_content(session, an, r.id, causes=[cause("root_cause", [ids["okta"]])])
    with pytest.raises(svc.Forbidden):
        rca.review(session, an, r.id)  # author cannot review
    with pytest.raises(svc.Forbidden):
        rca.review(session, world["agent"], r.id)
    with pytest.raises(svc.Conflict):
        rca.approve(session, adm, r.id)  # not reviewed
    rca.review(session, cmd, r.id)
    with pytest.raises(svc.Conflict):
        rca.set_content(session, an, r.id, causes=[cause("root_cause", [ids["okta"]])])  # immutable once reviewed
    with pytest.raises(svc.Forbidden):
        rca.approve(session, world["analyst"], r.id)
    approved = rca.approve(session, adm, r.id)
    assert approved.status == "approved" and approved.approved_by == adm.id
    v2 = rca.revise(session, an, r.id)
    assert v2.version == 2 and v2.status == "draft" and v2.supersedes_id == r.id and v2.causes == r.causes
    with pytest.raises(svc.Conflict):
        rca.revise(session, an, r.id)  # only the latest version
    with pytest.raises(svc.Conflict):
        rca.create_rca(session, an, inc.id)
    assert session.get(type(r), r.id).status == "approved"  # history preserved


def test_author_approval_blocked_when_author_is_privileged(session, world):
    inc, ids = scenario(session, world)
    cmd = world["incident_commander"]
    r = rca.create_rca(session, cmd, inc.id)
    rca.set_content(session, cmd, r.id, causes=[cause("root_cause", [ids["okta"]])])
    rca.review(session, world["analyst"], r.id)
    with pytest.raises(svc.Forbidden):
        rca.approve(session, cmd, r.id)
    assert rca.approve(session, world["security_admin"], r.id).status == "approved"


def test_agent_can_draft_but_not_review_or_approve(session, world):
    inc, ids = scenario(session, world)
    r = rca.create_rca(session, world["agent"], inc.id, "agent draft")
    rca.set_content(session, world["agent"], r.id, causes=[cause("unconfirmed", [ids["okta"]], "correlation_only", unknowns=["x"])])
    with pytest.raises(svc.Forbidden):
        rca.review(session, world["agent"], r.id)
    with pytest.raises(svc.Forbidden):
        rca.approve(session, world["agent"], r.id)


def test_attack_timeline_uses_only_evidence_tags(session, world):
    inc, ids = scenario(session, world)
    svc.add_evidence(session, world["analyst"], inc.id, source_system="cloudtrail", source_event_id="t1",
                     event_type="iam.CreateAccessKey", affected_entity="user:jdoe", event_ts=TS, raw={"a": 1}, raw_ref="r",
                     normalized={"mitre_technique": "T1098.001", "attack_phase": "persistence"})
    svc.add_evidence(session, world["analyst"], inc.id, source_system="cloudtrail", source_event_id="t2",
                     event_type="x", affected_entity="user:jdoe", event_ts=TS, raw={"a": 2}, raw_ref="r",
                     normalized={"mitre_technique": "bogus", "attack_phase": "persistence"})
    tl = rca.attack_timeline(session, world["analyst"], inc.id)
    mapped = [e for e in tl["events"] if e["technique"]]
    assert len(mapped) == 1 and mapped[0]["phase"] == "persistence" and tl["unmapped_events"] == len(tl["events"]) - 1
    assert [e["ts"] for e in tl["events"]] == sorted(e["ts"] for e in tl["events"])
    with pytest.raises(svc.NotFound):
        rca.attack_timeline(session, world["other_admin"], inc.id)


def test_tenant_isolation(session, world):
    inc, ids, r = setup(session, world)
    o = world["other_admin"]
    for call in (lambda: rca.get_rca(session, o, r.id), lambda: rca.create_rca(session, o, inc.id),
                 lambda: rca.review(session, o, r.id)):
        with pytest.raises(svc.NotFound):
            call()
