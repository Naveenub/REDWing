import json

from app import contracts
from app.domain.enums import ActionLevel
from tests.conftest import make_user
from tests.report_helpers import rich
from tests.test_api import H


def test_frontend_contracts_match_backend_rules():
    """Fails if authz or lifecycle rules changed without re-running: python -m app.cli export-contracts"""
    for name, body in contracts.build().items():
        on_disk = (contracts.LIB / name).read_text()
        assert json.loads(on_disk) == json.loads(body), f"{name} is stale; run `python -m app.cli export-contracts`"


def test_me_and_users_are_tenant_scoped(client, world):
    me = client.get("/me", headers=H(world["analyst"])).json()
    assert me == {"id": str(world["analyst"].id), "email": "analyst@acme.test", "role": "analyst", "org_id": str(world["org"].id)}
    assert client.get("/me").status_code == 401
    users = client.get("/users", headers=H(world["analyst"])).json()
    assert {u["email"] for u in users} >= {"analyst@acme.test", "commander2@acme.test", "compliance_legal@acme.test"}
    assert all(u["email"].endswith("@acme.test") for u in users) and all(set(u) == {"id", "email", "role"} for u in users)
    assert [u["email"] for u in client.get("/users", headers=H(world["other_admin"])).json()] == ["admin@other.test"]


def test_action_and_transition_listings(client, world, session):
    inc, _ = rich(session, world)
    iid = str(inc.id)
    acts = client.get(f"/incidents/{iid}/actions", headers=H(world["viewer"])).json()
    assert len(acts) == 1 and acts[0]["status"] == "executed" and acts[0]["required_approvals"] == 1
    assert acts[0]["approvals"][0]["approver_id"] == str(world["approver"].id) and acts[0]["execution_result"]["simulated"] is True
    from app import services as svc
    pend = svc.request_action(session, world["agent"], inc.id, kind="block_indicator", level=ActionLevel.HIGH_IMPACT,
                              params={"indicator": "x"}, idempotency_key="ui-l3", rollback_plan="unblock")
    org = client.get("/actions?status=pending_approval", headers=H(world["approver"])).json()
    assert [a["id"] for a in org] == [str(pend.id)] and org[0]["required_approvals"] == 2
    assert client.get("/actions", headers=H(world["approver"])).json().__len__() == 2
    assert client.get("/actions", headers=H(world["other_admin"])).json() == []
    tr = client.get(f"/incidents/{iid}/transitions", headers=H(world["viewer"])).json()
    assert [t["to_stage"] for t in tr][:2] == ["triage", "declared"] and tr[-1]["to_stage"] == "containing"
    assert client.get(f"/incidents/{iid}/actions", headers=H(world["other_admin"])).status_code == 404
    assert client.get(f"/incidents/{iid}/transitions", headers=H(world["other_admin"])).status_code == 404
