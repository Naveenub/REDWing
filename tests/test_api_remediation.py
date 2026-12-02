from tests.conftest import TS
from tests.test_api import H
from tests.test_remediation import F_HIGH, seed


def test_api_remediation_flow(client, world, session):
    cmd, an, ap, c2, ag = (world[k] for k in ("incident_commander", "analyst", "approver", "commander2", "agent"))
    inc, _ = seed(session, world)
    iid = str(inc.id)
    gen = client.post(f"/incidents/{iid}/remediation/generate", headers=H(ag))
    assert gen.status_code == 201 and len(gen.json()) == 2
    assert client.post(f"/incidents/{iid}/remediation/generate", headers=H(world["viewer"])).status_code == 403
    assert client.post(f"/incidents/{iid}/remediation/generate", headers=H(world["other_admin"])).status_code == 404
    aid = gen.json()[0]["id"]
    assert client.post(f"/remediation/{aid}/priority", headers=H(cmd), json=F_HIGH.model_dump()).json()["priority"] == 2
    assert client.post(f"/remediation/{aid}/assign", headers=H(ag), json={"owner_id": str(an.id)}).status_code == 403
    r = client.post(f"/remediation/{aid}/assign", headers=H(cmd),
                    json={"owner_id": str(an.id), "due_at": "2099-01-01T00:00:00Z", "approver_id": str(ap.id)})
    assert r.json()["status"] == "assigned"
    assert client.post(f"/remediation/{aid}/transition", headers=H(an), json={"to": "in_progress"}).status_code == 409
    client.post(f"/remediation/{aid}/plan", headers=H(an), json={
        "implementation_plan": "p", "acceptance_criteria": "c", "verification_procedure": "v"})
    assert client.post(f"/remediation/{aid}/transition", headers=H(an), json={"to": "pending_approval"}).status_code == 200
    assert client.post(f"/remediation/{aid}/plan-decision", headers=H(an), json={}).status_code == 403
    assert client.post(f"/remediation/{aid}/plan-decision", headers=H(ap), json={}).json()["status"] == "in_progress"
    assert client.post(f"/remediation/{aid}/implement", headers=H(an), json={"completion_evidence": []}).status_code == 422
    assert client.post(f"/remediation/{aid}/implement", headers=H(an),
                       json={"completion_evidence": [{"ref": "CHG-7"}]}).json()["status"] == "implemented"
    assert client.post(f"/remediation/{aid}/transition", headers=H(an), json={"to": "verified"}).status_code == 409
    client.post(f"/remediation/{aid}/transition", headers=H(an), json={"to": "pending_verification"})
    ev = client.post(f"/incidents/{iid}/evidence", headers=H(c2), json={
        "source_system": "scanner", "source_event_id": "api-v1", "event_type": "scan.pass", "affected_entity": "user:jdoe",
        "event_ts": TS.isoformat(), "raw": {"ok": 1}, "raw_ref": "scanner://api-v1", "synthetic": True}).json()["id"]
    chk = {"checks": [{"name": "revoked", "passed": True, "evidence_ids": [ev]}]}
    assert client.post(f"/remediation/{aid}/verify", headers=H(an), json=chk).status_code == 403
    assert client.post(f"/remediation/{aid}/verify", headers=H(c2), json=chk).json()["status"] == "verified"
    assert client.post(f"/remediation/{aid}/close", headers=H(an), json={}).status_code == 403
    assert client.post(f"/remediation/{aid}/close", headers=H(ap), json={"comment": "ok"}).json()["status"] == "closed"
    m = client.get("/remediation/metrics", headers=H(cmd)).json()
    assert m["verified_or_closed"] == 1 and m["includes_synthetic"] is True
    rm = client.get("/remediation/roadmap", headers=H(cmd)).json()
    assert len(rm["high"]) == 1 and rm["high"][0]["id"] != aid  # closed work leaves the roadmap
    assert client.get("/audit/verify", headers=H(cmd)).json()["ok"] is True
