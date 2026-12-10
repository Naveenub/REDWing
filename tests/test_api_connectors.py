import json

from tests.test_api import H


def test_api_connector_lifecycle_alert_to_incident(client, world):
    adm, an, vw, ag = world["security_admin"], world["analyst"], world["viewer"], world["agent"]
    assert client.get("/connectors/adapters", headers=H(vw)).status_code == 200
    body = {"name": "defender-demo", "adapter": "defender_endpoint_alerts", "mode": "fixture"}
    assert client.post("/connectors", headers=H(an), json=body).status_code == 403
    assert client.post("/connectors", headers=H(adm), json={**body, "settings": {"token": "abc123456789"}}).status_code == 422
    assert client.post("/connectors", headers=H(adm), json={**body, "mode": "live"}).status_code == 422
    r = client.post("/connectors", headers=H(adm), json=body)
    assert r.status_code == 201 and r.json()["simulated"] is True and r.json()["health"]["status"] == "never_run"
    cid = r.json()["id"]
    assert client.post("/connectors", headers=H(adm), json=body).status_code == 409
    assert client.post(f"/connectors/{cid}/sync", headers=H(vw)).status_code == 403
    assert client.post(f"/connectors/{cid}/sync", headers=H(ag)).status_code == 403
    run = client.post(f"/connectors/{cid}/sync", headers=H(an))
    assert run.status_code == 201 and run.json()["status"] == "completed" and run.json()["ingested"] == 3 and run.json()["synthetic"] is True
    assert run.json()["duplicates"] == 1 and run.json()["event_errors"] == 1
    d = client.get(f"/connectors/{cid}", headers=H(vw)).json()
    assert d["health"]["status"] == "healthy" and d["total_ingested"] == 3 and len(d["runs"]) == 1
    assert client.get("/telemetry/events", headers=H(vw)).status_code == 403
    ev = client.get("/telemetry/events?alerts_only=true&q=credential", headers=H(ag)).json()
    assert len(ev) == 1 and ev[0]["mitre_technique"] == "T1003" and ev[0]["synthetic"] is True
    inc = client.post(f"/telemetry/events/{ev[0]['id']}/incident", headers=H(ag))
    assert inc.status_code == 201 and inc.json()["stage"] == "alert_received" and inc.json()["severity"] is None and inc.json()["synthetic"] is True
    assert client.post(f"/telemetry/events/{ev[0]['id']}/incident", headers=H(an)).status_code == 409
    assert client.post(f"/telemetry/events/{ev[0]['id']}/incident", headers=H(vw)).status_code == 403
    others = client.get("/telemetry/events?q=PowerShell", headers=H(an)).json()
    att = client.post(f"/incidents/{inc.json()['id']}/evidence/from-telemetry", headers=H(an), json={"event_ids": [others[0]["id"]]})
    assert att.status_code == 201 and len(att.json()["evidence_ids"]) == 1
    assert client.get(f"/incidents/{inc.json()['id']}/evidence/verify", headers=H(an)).json()["ok"] is True
    st = client.post(f"/connectors/{cid}/self-test", headers=H(vw)).json()
    assert st["passed"] and "SYNTHETIC" in st["note"]
    assert client.post(f"/connectors/{cid}/enabled", headers=H(adm), json={"enabled": False}).json()["health"]["status"] == "disabled"
    assert client.post(f"/connectors/{cid}/sync", headers=H(an)).status_code == 409
    assert len(client.get(f"/connectors/{cid}/runs", headers=H(vw)).json()) == 1
    o = H(world["other_admin"])
    assert client.get(f"/connectors/{cid}", headers=o).status_code == 404 and client.get("/connectors", headers=o).json() == []
    assert client.get("/telemetry/events", headers=o).json() == []
    assert "secret" not in json.dumps(client.get("/connectors", headers=H(vw)).json()).lower().replace("secret_ref", "").replace("secret_env_var", "")
    assert client.get("/audit/verify", headers=H(world["incident_commander"])).json()["ok"] is True
