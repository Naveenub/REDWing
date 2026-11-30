from tests.conftest import HIGH, TS


def H(u):
    return {"X-User-Id": str(u.id)}


def test_api_flow_and_authz(client, world):
    a, cmd, ap, ag = world["analyst"], world["incident_commander"], world["approver"], world["agent"]
    assert client.get("/incidents").status_code == 401
    r = client.post("/incidents", json={"title": "Synthetic S3 exfil", "category": "data_exfiltration", "synthetic": True}, headers=H(a))
    assert r.status_code == 201
    iid = r.json()["id"]
    assert client.post(f"/incidents/{iid}/severity", json={"inputs": HIGH.model_dump()}, headers=H(a)).json()["severity"] == 1
    ev = client.post(f"/incidents/{iid}/evidence", headers=H(a), json={
        "source_system": "cloudtrail", "source_event_id": "c1", "event_type": "s3.GetObject",
        "affected_entity": "bucket:crown", "event_ts": TS.isoformat(), "raw": {"x": 1}, "raw_ref": "s3://r/c1", "synthetic": True})
    assert ev.status_code == 201 and len(ev.json()["raw_sha256"]) == 64
    assert client.get(f"/incidents/{iid}/evidence/verify", headers=H(a)).json()["ok"] is True
    assert client.post(f"/incidents/{iid}/findings", headers=H(a),
                       json={"kind": "confirmed", "statement": "bulk read", "evidence_ids": [ev.json()["id"]]}).status_code == 201
    assert client.post(f"/incidents/{iid}/findings", headers=H(a), json={"kind": "confirmed", "statement": "none"}).status_code == 422
    act = client.post(f"/incidents/{iid}/actions", headers=H(ag), json={
        "kind": "revoke_sessions", "level": 2, "params": {"user": "jdoe"}, "idempotency_key": "api-1"})
    assert act.status_code == 201
    aid = act.json()["id"]
    assert client.post(f"/actions/{aid}/approval", json={}, headers=H(ag)).status_code == 403
    assert client.post(f"/actions/{aid}/execute", headers=H(cmd)).status_code == 403
    assert client.post(f"/actions/{aid}/approval", json={}, headers=H(ap)).json()["status"] == "approved"
    assert client.post(f"/actions/{aid}/execute", headers=H(cmd)).json()["execution_result"]["simulated"] is True
    assert client.get("/audit/verify", headers=H(cmd)).json()["ok"] is True
    assert client.get("/audit/verify", headers=H(a)).status_code == 403


def test_api_cross_tenant_404(client, world):
    r = client.post("/incidents", json={"title": "Org A incident", "category": "identity"}, headers=H(world["analyst"]))
    iid = r.json()["id"]
    assert client.get(f"/incidents/{iid}", headers=H(world["other_admin"])).status_code == 404
    assert client.get("/incidents", headers=H(world["other_admin"])).json() == []
