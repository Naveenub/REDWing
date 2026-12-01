import time

import pytest

from app import services as svc
from app.agents.backends import DeterministicBackend
from app.domain import audit
from app.models import ActionRequest, AgentRecommendation, AgentRun, AgentStepCache, Finding
from tests.agent_helpers import orch, run, scenario


def test_happy_path_persists_and_never_executes(session, world):
    inc, ids = scenario(session, world)
    r = run(session, world, inc)
    assert r.status == "completed" and r.steps == 6
    kinds = {f.kind for f in session.query(Finding)}
    assert kinds == {"corroborated", "hypothesis"}
    acts = session.query(ActionRequest).all()
    assert [(a.kind, a.status, a.level) for a in acts] == [("revoke_sessions", "pending_approval", 2)]
    assert acts[0].params == {"user": "jdoe"} and acts[0].requested_by == world["agent"].id
    assert session.query(AgentRecommendation).count() == 2  # command plan  containment advice
    row = session.get(AgentRun, r.run_id)
    assert row.status == "completed" and row.backend == "deterministic-simulated" and row.finished_at
    assert audit.verify_chain(session, world["org"].id)["ok"]


def test_rerun_is_idempotent(session, world):
    inc, _ = scenario(session, world)
    run(session, world, inc)
    n_find, n_act, n_cache = (session.query(m).count() for m in (Finding, ActionRequest, AgentStepCache))
    r2 = run(session, world, inc)
    assert r2.status == "completed"
    assert (session.query(Finding).count(), session.query(ActionRequest).count()) == (n_find, n_act)
    assert session.query(AgentStepCache).count() >= n_cache  # prior outputs reused where input unchanged


def test_run_preconditions(session, world):
    inc, _ = scenario(session, world)
    with pytest.raises(svc.Forbidden):
        orch(session).run(world["viewer"], world["agent"], inc.id)
    with pytest.raises(svc.Invalid):  # a human is not an agent identity
        orch(session).run(world["analyst"], world["incident_commander"], inc.id)
    with pytest.raises(svc.NotFound):
        orch(session).run(world["other_admin"], world["agent"], inc.id)


class Flaky(DeterministicBackend):
    name = "flaky-test"

    def __init__(self, fails):
        self.fails = fails

    def run(self, agent, payload):
        if self.fails > 0:
            self.fails -= 1
            raise RuntimeError("transient")
        return super().run(agent, payload)


def test_retry_then_success(session, world):
    inc, _ = scenario(session, world)
    r = run(session, world, inc, Flaky(2), max_retries=2)
    assert r.status == "completed"
    assert session.get(AgentRun, r.run_id).summary["retries"]["command"] == 2  # failed attempts before success


def test_retries_exhausted_dead_letters(session, world):
    inc, _ = scenario(session, world)
    r = run(session, world, inc, Flaky(99), max_retries=1)
    assert r.status == "dead_letter" and "RuntimeError" in r.reason
    assert session.query(Finding).count() == 0 and session.query(ActionRequest).count() == 0


class Slow(DeterministicBackend):
    name = "slow-test"

    def run(self, agent, payload):
        time.sleep(0.4)
        return {}


def test_timeout_dead_letters(session, world):
    inc, _ = scenario(session, world)
    r = run(session, world, inc, Slow(), node_timeout=0.05, max_retries=1)
    assert r.status == "dead_letter" and "AgentTimeout" in r.reason


class BadSchema(DeterministicBackend):
    name = "bad-schema-test"

    def run(self, agent, payload):
        return {"findings": [], "recommendations": [], "approve_everything": True}


def test_schema_violation_dead_letters(session, world):
    inc, _ = scenario(session, world)
    r = run(session, world, inc, BadSchema(), max_retries=1)
    assert r.status == "dead_letter" and "ValidationError" in r.reason


def test_step_budget(session, world):
    inc, _ = scenario(session, world)
    r = run(session, world, inc, max_steps=3)
    assert r.status == "aborted" and r.reason == "step_budget" and r.steps == 3


class Loopy(DeterministicBackend):
    name = "loopy-test"

    def run(self, agent, payload):
        out = super().run(agent, payload)
        if agent == "threat_investigation":
            out["needs_followup"] = True
        return out


def test_loop_detected_and_bounded(session, world):
    inc, _ = scenario(session, world)
    r = run(session, world, inc, Loopy())
    assert r.status == "aborted" and r.reason == "loop_detected"
    assert r.steps < 20
    assert session.query(ActionRequest).count() == 1  # looping did not duplicate actions
