from tests.agent_helpers import scenario
from tests.conftest import HIGH
from tests.test_api import H


def test_api_agent_run_and_coordination(client, world, session):
    a, cmd, c2, ap = world["analyst"], world["incident_commander"], world["commander2"], world["approver"]
    inc, _ = scenario(session, world)
    iid = str(inc.id)
    r = client.post(f"/incidents/{iid}/agent-runs", headers=H(a))
    assert r.status_code == 201 and r.json()["status"] == "completed"
    assert r.json()["backend"] == "deterministic-simulated" and len(r.json()["actions_requested"]) == 1
    assert client.post(f"/incidents/{iid}/agent-runs", headers=H(world["viewer"])).status_code == 403
    assert client.post(f"/incidents/{iid}/agent-runs", headers=H(world["other_admin"])).status_code == 404

    ws = client.post(f"/incidents/{iid}/workstreams", headers=H(cmd),
                     json={"name": "Identity", "objective": "contain jdoe", "owner_id": str(a.id)})
    assert ws.status_code == 201
    assert client.post(f"/incidents/{iid}/workstreams", headers=H(a),
                       json={"name": "x", "objective": "y", "owner_id": str(a.id)}).status_code == 403
    assert client.post(f"/incidents/{iid}/workstreams", headers=H(cmd),
                       json={"name": "x", "objective": "y", "owner_id": str(world["agent"].id)}).status_code == 422
    t = client.post(f"/workstreams/{ws.json()['id']}/tasks", headers=H(cmd),
                    json={"title": "Review sign-ins", "owner_id": str(a.id)})
    assert t.status_code == 201
    assert client.post(f"/tasks/{t.json()['id']}/status", headers=H(a), json={"status": "in_progress"}).json()["status"] == "in_progress"
    assert client.post(f"/incidents/{iid}/decisions", headers=H(world["agent"]),
                       json={"title": "t", "chosen_option": "o", "rationale": "r"}).status_code == 403

    svc_commander = client.post(f"/incidents/{iid}/commander", headers=H(cmd), json={"commander_id": str(cmd.id)})
    assert svc_commander.status_code == 200
    h = client.post(f"/incidents/{iid}/handoffs", headers=H(cmd), json={"to_commander_id": str(c2.id), "note": "shift"})
    assert h.status_code == 201 and h.json()["status"] == "pending"
    assert client.post(f"/handoffs/{h.json()['id']}/acknowledge", headers=H(cmd), json={}).status_code == 403
    done = client.post(f"/handoffs/{h.json()['id']}/acknowledge", headers=H(c2), json={"comment": "ok"})
    assert done.json()["status"] == "acknowledged"
    assert client.get(f"/incidents/{iid}", headers=H(c2)).json()["commander_id"] == str(c2.id)
    assert client.get("/audit/verify", headers=H(c2)).json()["ok"] is True
