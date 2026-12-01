import uuid

from app import services as svc
from app.agents.backends import DeterministicBackend
from app.agents.orchestrator import Orchestrator, OrchestratorConfig
from tests.conftest import TS


def add_ev(s, w, inc, src, eid, entity, raw=None, etype="auth.event"):
    return svc.add_evidence(s, w["analyst"], inc.id, source_system=src, source_event_id=eid, event_type=etype,
                            affected_entity=entity, event_ts=TS, raw=raw or {"msg": f"{src} {eid}"},
                            raw_ref=f"{src}://{eid}", synthetic=True)


def scenario(s, w):
    """SYNTHETIC: jdoe seen by two independent sources, one host seen by one source."""
    inc = svc.create_incident(s, w["analyst"], "Synthetic account takeover", "identity", synthetic=True)
    svc.assess_severity(s, w["analyst"], inc.id, __import__("tests.conftest", fromlist=["HIGH"]).HIGH)
    ids = {
        "okta": add_ev(s, w, inc, "okta", "o1", "user:jdoe").id,
        "aws": add_ev(s, w, inc, "cloudtrail", "c1", "user:jdoe").id,
        "edr": add_ev(s, w, inc, "edr", "d1", "host:ws-17").id,
    }
    return inc, ids


def orch(s, backend=None, **cfg):
    base = dict(sleeper=lambda _: None, node_timeout=2.0)
    base.update(cfg)
    return Orchestrator(s, backend or DeterministicBackend(), OrchestratorConfig(**base))


def run(s, w, inc, backend=None, **cfg):
    return orch(s, backend, **cfg).run(w["analyst"], w["agent"], inc.id)
