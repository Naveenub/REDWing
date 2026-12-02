import datetime as dt
import uuid

import pytest

from app import hunting as hunt
from app import services as svc
from app.models import AuditRecord, Incident, IncidentTransition
from tests.agent_helpers import add_ev, scenario
from tests.conftest import TS

WS, WE = TS - dt.timedelta(days=1), TS + dt.timedelta(days=30)
IOC = [{"type": "ip", "value": "203.0.113.66"}]


def base(s, w):
    inc, ids = scenario(s, w)
    add_ev(s, w, inc, "firewall", "fw1", "host:ws-17", {"dst": "203.0.113.66", "action": "allow"})
    return inc


def mk(s, w, inc, sources=("okta", "cloudtrail", "edr", "firewall"), **kw):
    return hunt.create_hunt(s, w["analyst"], inc.id, kw.get("ind", IOC), kw.get("ws", WS), kw.get("we", WE), list(sources))


def test_validation(session, world):
    inc = base(session, world)
    an = world["analyst"]
    for bad in ([], [{"type": "nope", "value": "abcdef"}], [{"type": "ip", "value": "ab"}], [{"type": "ip"}]):
        with pytest.raises(svc.Invalid):
            hunt.create_hunt(session, an, inc.id, bad, WS, WE)
    with pytest.raises(svc.Invalid):
        hunt.create_hunt(session, an, inc.id, IOC, WE, WS)
    with pytest.raises(svc.Invalid):
        hunt.create_hunt(session, an, inc.id, IOC, TS - dt.timedelta(days=400), TS)
    with pytest.raises(svc.Forbidden):
        hunt.create_hunt(session, world["viewer"], inc.id, IOC, WS, WE)


def test_baseline_in_scope_hits_are_not_additional(session, world):
    inc = base(session, world)  # firewall event on host:ws-17 is already in incident scope
    h = hunt.run_hunt(session, world["agent"], mk(session, world, inc).id)
    assert len(h.results["hits"]) == 1 and h.results["additional_evidence_ids"] == []
    assert h.assessment == "no_additional_evidence_within_scope" and h.status == "completed"
    assert any("substring" in l for l in h.coverage_limitations)


def test_no_declared_sources_or_missing_source_is_incomplete_not_clean(session, world):
    inc = base(session, world)
    h = hunt.run_hunt(session, world["analyst"], mk(session, world, inc, sources=()).id)
    assert h.assessment == "investigation_incomplete_insufficient_telemetry"
    assert any("coverage of the window is unknown" in l for l in h.coverage_limitations)
    h2 = hunt.run_hunt(session, world["analyst"], mk(session, world, inc, sources=("okta", "dns-resolver")).id)
    assert h2.assessment == "investigation_incomplete_insufficient_telemetry"
    assert any("dns-resolver" in l for l in h2.coverage_limitations)


def test_no_indicator_matches_but_full_coverage_is_clean_within_scope(session, world):
    inc = base(session, world)
    h = hunt.run_hunt(session, world["analyst"], mk(session, world, inc, ind=[{"type": "ip", "value": "198.51.100.200"}]).id)
    assert h.results["hits"] == [] and h.assessment == "no_additional_evidence_within_scope"


def test_additional_evidence_from_new_entity_other_incident_and_post_containment(session, world):
    inc = base(session, world)
    new_ent = add_ev(session, world, inc, "dns", "d1", "host:build-02", {"q": "203.0.113.66"})  # in-scope entity, but after containment
    other = svc.create_incident(session, world["analyst"], "Unrelated synthetic", "endpoint", synthetic=True)
    rel = add_ev(session, world, other, "edr", "r1", "host:db-09", {"conn": "203.0.113.66"})
    session.add(IncidentTransition(org_id=world["org"].id, incident_id=inc.id, from_stage="containment_planned",
                                   to_stage="containing", actor_id=world["incident_commander"].id,
                                   at=TS - dt.timedelta(hours=1)))
    session.commit()
    h = hunt.run_hunt(session, world["analyst"], mk(session, world, inc).id)
    assert h.assessment == "additional_suspicious_evidence"
    reasons = {x["evidence_id"]: x["reasons"] for x in h.results["hits"]}
    assert "other_incident" in reasons[str(rel.id)] and str(other.id) in h.results["related_incidents"]
    assert "host:db-09" in h.results["new_entities"]
    assert any("after_containment" in r for r in reasons.values())  # all fixture events are at TS, after containment
    assert str(new_ent.id) in h.results["additional_evidence_ids"]


def test_window_bounds_and_tenant_isolation(session, world):
    inc = base(session, world)
    outside = hunt.run_hunt(session, world["analyst"], hunt.create_hunt(
        session, world["analyst"], inc.id, IOC, TS + dt.timedelta(days=5), TS + dt.timedelta(days=9), ["firewall"]).id)
    assert outside.results["hits"] == []
    # evidence of another organization must never be searched
    o = world["other_admin"]
    foreign = svc.create_incident(session, o, "Foreign", "endpoint", synthetic=True)
    svc.add_evidence(session, o, foreign.id, source_system="firewall", source_event_id="f1", event_type="x",
                     affected_entity="host:foreign", event_ts=TS, raw={"dst": "203.0.113.66"}, raw_ref="r")
    h = hunt.run_hunt(session, world["analyst"], mk(session, world, inc).id)
    assert all(x["entity"] != "host:foreign" for x in h.results["hits"])
    for call in (lambda: hunt.get_hunt(session, o, h.id), lambda: hunt.run_hunt(session, o, h.id),
                 lambda: hunt.create_hunt(session, o, inc.id, IOC, WS, WE)):
        with pytest.raises(svc.NotFound):
            call()


def test_confirm_continued_compromise_rules_and_reopen(session, world):
    inc = base(session, world)
    other = svc.create_incident(session, world["analyst"], "Other", "endpoint", synthetic=True)
    rel = add_ev(session, world, other, "edr", "r2", "host:db-09", {"conn": "203.0.113.66"})
    h = hunt.run_hunt(session, world["analyst"], mk(session, world, inc).id)
    adm, cmd = world["security_admin"], world["incident_commander"]
    with pytest.raises(svc.Forbidden):
        hunt.confirm_continued_compromise(session, world["agent"], h.id, [rel.id], "r")
    with pytest.raises(svc.Forbidden):
        hunt.confirm_continued_compromise(session, world["analyst"], h.id, [rel.id], "r")
    with pytest.raises(svc.Invalid):
        hunt.confirm_continued_compromise(session, adm, h.id, [uuid.uuid4()], "r")
    with pytest.raises(svc.Invalid):
        hunt.confirm_continued_compromise(session, adm, h.id, [rel.id], "  ")
    session.get(Incident, inc.id).stage = "closed"
    session.commit()
    out = hunt.confirm_continued_compromise(session, adm, h.id, [rel.id], "same C2 IP active on db-09 after closure")
    assert out.assessment == "confirmed_continued_compromise" and out.confirmed_by == adm.id
    assert svc.get_incident(session, adm, inc.id).stage == "reopened"
    assert session.query(AuditRecord).filter_by(action="hunt.confirmed_continued_compromise").count() == 1
    with pytest.raises(svc.Conflict):
        hunt.run_hunt(session, world["analyst"], h.id)
