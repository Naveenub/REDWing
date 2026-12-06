from tests.agent_helpers import scenario
from tests.test_api import H
from tests.test_detection import NEG, POS, SIGMA


def test_api_detection_lifecycle_and_coverage(client, world, session):
    an, cmd, vw, ag = world["analyst"], world["incident_commander"], world["viewer"], world["agent"]
    inc, _ = scenario(session, world)
    body = {"name": "admin-signin", "format": "sigma", "domain": "identity", "content": SIGMA, "metadata": {"telemetry_sources": ["okta"]}}
    assert client.post("/detection/rules", headers=H(vw), json=body).status_code == 403
    assert client.post("/detection/rules", headers=H(an), json={**body, "content": "not: [valid"}).status_code == 422
    r = client.post("/detection/rules", headers=H(an), json=body)
    assert r.status_code == 201 and r.json()["validation"]["status"] == "incomplete" and r.json()["mitre"] == ["T1078"]
    rid = r.json()["id"]
    assert client.post("/detection/rules", headers=H(an), json=body).status_code == 409
    sug = client.get(f"/detection/rules/{rid}/test-suggestions", headers=H(ag)).json()
    assert sug["positive"] and sug["negative"]
    assert client.post(f"/detection/rules/{rid}/runs", headers=H(an), json={}).status_code == 409  # no tests yet
    for name, kind, ev in (("p", "positive", POS), ("n", "negative", NEG)):
        assert client.post(f"/detection/rules/{rid}/tests", headers=H(an), json={"name": name, "kind": kind, "event": ev}).status_code == 201
    run = client.post(f"/detection/rules/{rid}/runs", headers=H(ag), json={})
    assert run.status_code == 201 and run.json()["passed"] and run.json()["validation"]["status"] == "validated"
    v2 = client.post(f"/detection/rules/{rid}/versions", headers=H(an), json={"content": SIGMA.replace("signin", "login"), "change_note": "rename"})
    assert v2.status_code == 201 and v2.json()["version"] == 2 and v2.json()["validation"]["status"] == "unvalidated"
    assert client.post(f"/detection/rules/{rid}/versions", headers=H(an), json={"content": SIGMA.replace("signin", "login")}).status_code == 409
    reg = client.post(f"/detection/rules/{rid}/runs", headers=H(an), json={}).json()
    assert reg["passed"] is False and reg["regressions"][0]["name"] == "p"

    assert client.post("/detection/telemetry", headers=H(an), json={"name": "okta", "domain": "identity", "status": "active"}).status_code == 201
    assert client.post("/detection/telemetry", headers=H(vw), json={"name": "x", "domain": "identity", "status": "active"}).status_code == 403
    assert client.post("/detection/targets", headers=H(an), json={"domain": "identity", "technique": "T1078"}).status_code == 403
    assert client.post("/detection/targets", headers=H(cmd), json={"domain": "identity", "technique": "T1078", "priority": 1}).status_code == 201
    cov = client.get("/detection/coverage", headers=H(vw)).json()
    assert [g["technique"] for g in cov["gaps"]] == ["T1078"] and "failed (1 test(s) failed)" in cov["gaps"][0]["reasons"][0]
    ident = next(m for m in cov["matrix"] if m["domain"] == "identity")
    assert ident["effective_techniques"] == [] and ident["declared_techniques"] == ["T1078"] and len(cov["matrix"]) == 8

    fb = client.post(f"/detection/rules/{rid}/feedback", headers=H(an), json={"disposition": "false_positive", "alert_ref": "A-1", "reason": "scanner"})
    assert fb.status_code == 201 and fb.json()["insufficient_data"] is True and fb.json()["false_positive_rate"] is None
    assert client.post(f"/detection/rules/{rid}/feedback", headers=H(ag), json={"disposition": "true_positive", "alert_ref": "A-2"}).status_code == 403
    m = client.post(f"/detection/missed-detections/incidents/{inc.id}", headers=H(an), json={"description": "no alert on lateral movement", "telemetry_available": True, "technique": "T1021"})
    assert m.status_code == 201
    assert client.get("/detection/missed-detections", headers=H(vw)).json()[0]["causes"] == ["no_rule_for_technique"]
    recs = client.get("/detection/recommendations", headers=H(vw)).json()
    assert {r_["type"] for r_ in recs} >= {"close_coverage_gap", "address_missed_detection"}
    assert client.post(f"/detection/rules/{rid}/retire", headers=H(an), json={"reason": "x"}).status_code == 403
    assert client.post(f"/detection/rules/{rid}/retire", headers=H(cmd), json={"reason": "replaced"}).json()["status"] == "retired"
    assert client.get("/detection/rules", headers=H(an)).json() == []

    o = H(world["other_admin"])
    assert client.get(f"/detection/rules/{rid}", headers=o).status_code == 404
    assert client.get("/detection/coverage", headers=o).json()["gaps"] == []
    assert client.get("/audit/verify", headers=H(cmd)).json()["ok"] is True
