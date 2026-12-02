import datetime as dt

from tests.agent_helpers import scenario
from tests.conftest import TS
from tests.test_api import H


def ev(client, hdr, iid, eid, etype, entity="user:jdoe", raw=None, src="scanner"):
    r = client.post(f"/incidents/{iid}/evidence", headers=hdr, json={
        "source_system": src, "source_event_id": eid, "event_type": etype, "affected_entity": entity,
        "event_ts": TS.isoformat(), "raw": raw or {"k": eid}, "raw_ref": f"{src}://{eid}", "synthetic": True})
    assert r.status_code == 201
    return r.json()["id"]


def test_api_post_incident_flow(client, world, session):
    an, cmd, adm, ag = world["analyst"], world["incident_commander"], world["security_admin"], world["agent"]
    inc, ids = scenario(session, world)
    iid = str(inc.id)
    r = client.post(f"/incidents/{iid}/inspections", headers=H(an),
                    json={"category": "identity", "owner_id": str(an.id)})
    assert r.status_code == 403
    r = client.post(f"/incidents/{iid}/inspections", headers=H(cmd), json={
        "category": "identity", "owner_id": str(an.id), "checks": ["mfa_auth_policies", "active_sessions_tokens"]})
    assert r.status_code == 201
    xid = r.json()["id"]
    run0 = client.post(f"/inspections/{xid}/run", headers=H(ag)).json()
    assert run0["verification_status"] == "inconclusive"
    ev(client, H(an), iid, "i1", "inspect.identity.mfa_auth_policies.pass")
    ev(client, H(an), iid, "i2", "inspect.identity.active_sessions_tokens.fail")
    run1 = client.post(f"/inspections/{xid}/run", headers=H(an)).json()
    assert run1["verification_status"] == "issues_found" and run1["failed_checks"] == ["active_sessions_tokens"]
    assert client.post(f"/inspections/{xid}/complete", headers=H(ag)).status_code == 403
    assert client.post(f"/inspections/{xid}/complete", headers=H(an)).json()["status"] == "completed"
    acts = client.post(f"/inspections/{xid}/remediation", headers=H(cmd))
    assert acts.status_code == 201 and len(acts.json()) == 1 and acts.json()[0]["category"] == "identity_remediation"

    h = client.post(f"/incidents/{iid}/hunts", headers=H(ag), json={
        "indicators": [{"type": "ip", "value": "203.0.113.66"}], "expected_sources": ["okta"],
        "window_start": (TS - dt.timedelta(days=1)).isoformat(), "window_end": (TS + dt.timedelta(days=1)).isoformat()})
    assert h.status_code == 201
    run = client.post(f"/hunts/{h.json()['id']}/run", headers=H(ag)).json()
    assert run["assessment"] == "no_additional_evidence_within_scope" and run["results"]["hits"] == []
    assert client.post(f"/hunts/{h.json()['id']}/confirm", headers=H(ag),
                       json={"evidence_ids": [], "rationale": "x"}).status_code == 403

    rr = client.post(f"/incidents/{iid}/rca", headers=H(an), json={"summary": "synthetic"})
    rid = rr.json()["id"]
    bad = client.post(f"/rca/{rid}/content", headers=H(an), json={"causes": [{
        "kind": "root_cause", "statement": "token reuse likely", "evidence_ids": [str(ids["okta"])],
        "causal_basis": "correlation_only"}]})
    assert bad.status_code == 422
    ok = client.post(f"/rca/{rid}/content", headers=H(an), json={"causes": [{
        "kind": "root_cause", "statement": "stolen session token reused", "evidence_ids": [str(ids["okta"])],
        "causal_basis": "direct_evidence", "mitre_techniques": ["T1078"]}]})
    assert ok.json()["root_cause_status"] == "determined"
    assert client.post(f"/rca/{rid}/review", headers=H(an)).status_code == 403
    assert client.post(f"/rca/{rid}/review", headers=H(cmd)).json()["status"] == "reviewed"
    assert client.post(f"/rca/{rid}/approve", headers=H(adm)).json()["status"] == "approved"
    v2 = client.post(f"/rca/{rid}/revise", headers=H(an))
    assert v2.status_code == 201 and v2.json()["version"] == 2
    assert [x["version"] for x in client.get(f"/incidents/{iid}/rca", headers=H(an)).json()] == [1, 2]
    assert client.get(f"/incidents/{iid}/attack-timeline", headers=H(an)).json()["incident_id"] == iid
    assert client.get(f"/incidents/{iid}/rca", headers=H(world["other_admin"])).status_code == 404
    assert client.get("/audit/verify", headers=H(cmd)).json()["ok"] is True
