import datetime as dt
import json
import uuid

import pytest
from sqlalchemy import text

from app import services as svc
from app.config import settings
from app.connectors import service as cs
from app.connectors.adapters import ADAPTERS
from app.connectors.contract import load_fixture
from app.detection import service as ds
from app.domain import audit
from app.domain.evidence import sha256_hex
from app.models import AuditRecord, ConnectorState, Evidence, SyncRun, TelemetryEvent
from tests.connector_helpers import Clock, FixedRng, OktaServer, ScriptedTransport, resp

SECRET = "s3cr3t-token-value"


class DictStore:
    def __init__(self, d=None):
        self.d = d or {}

    def get(self, ref):
        return self.d.get(ref)


def mk(s, w, adapter="okta_system_log", name=None, mode="fixture", config=None, secret_ref=None, by="security_admin"):
    return cs.create_connector(s, w[by], name or f"{adapter}-demo", adapter, mode, config, secret_ref)


def sync(s, w, c, by="analyst", **kw):
    clock = Clock()
    kw.setdefault("sleeper", clock.sleep)
    kw.setdefault("clock", clock.now)
    kw.setdefault("rng", FixedRng())
    return cs.run_sync(s, w[by], c.id, **kw), clock


def state(s, c):
    s.expire_all()
    return s.get(ConnectorState, c.id)


@pytest.fixture()
def live(monkeypatch):
    monkeypatch.setattr(settings, "connector_allowed_hosts", "127.0.0.1")
    monkeypatch.setattr(settings, "connector_allow_http_loopback", True)


# ---------------------------------------------------------------- management
def test_create_connector_rules(session, world, monkeypatch):
    for who in ("analyst", "incident_commander", "agent", "viewer"):
        with pytest.raises(svc.Forbidden):
            mk(session, world, by=who)
    bad = [dict(adapter="nope"), dict(mode="hybrid"), dict(config={"token": "abc"}), dict(config={"api_key": "x"}), dict(config={"page_size": 0}),
           dict(config={"rate_per_s": 0}), dict(name="ab"), dict(secret_ref="has space"), dict(mode="live", adapter="aws_cloudtrail")]
    for b in bad:
        with pytest.raises(svc.Invalid):
            mk(session, world, **b)
    with pytest.raises(svc.Invalid, match="Credentials are never settings"):
        mk(session, world, config={"password": "x"})
    with pytest.raises(svc.Invalid, match="needs settings.base_url"):
        mk(session, world, mode="live")
    monkeypatch.setattr(settings, "connector_allowed_hosts", "")
    with pytest.raises(svc.Invalid, match="default-deny"):
        mk(session, world, mode="live", config={"base_url": "https://acme.okta.com"}, secret_ref="okta-prod")
    monkeypatch.setattr(settings, "connector_allowed_hosts", "acme.okta.com")
    c = mk(session, world, mode="live", config={"base_url": "https://acme.okta.com"}, secret_ref="okta-prod", name="okta-live")
    v = cs.view(session, c)
    assert v["secret_ref"] == "okta-prod" and v["secret_env_var"] == "REDWING_SECRET_OKTA_PROD" and "token" not in json.dumps(v).lower().replace("secret_env_var", "")
    assert v["health"]["status"] == "never_run" and v["simulated"] is False
    f = mk(session, world, name="okta-fixture")
    assert cs.view(session, f)["simulated"] is True
    with pytest.raises(svc.Conflict):
        mk(session, world, name="okta-fixture")
    assert {a["name"] for a in cs.list_adapters()} == set(ADAPTERS) and [a["name"] for a in cs.list_adapters() if a["live_supported"]] == ["okta_system_log"]


# ---------------------------------------------------------------- fixture sync, per adapter
@pytest.mark.parametrize("name", sorted(ADAPTERS))
def test_fixture_sync_matches_the_fixture_exactly_and_is_idempotent(session, world, name):
    exp = load_fixture(ADAPTERS[name])["expected"]
    c = mk(session, world, name)
    run, _ = sync(session, world, c)
    assert run.status == "completed" and run.synthetic is True
    assert (run.fetched, run.ingested, run.duplicates, run.event_errors) == (exp["raw_events"] - exp["malformed"] + exp["malformed"], exp["valid_unique"], exp["duplicates"], exp["malformed"])
    assert run.samples and run.samples[0]["error"] and run.error is None
    rows = session.query(TelemetryEvent).all()
    assert len(rows) == exp["valid_unique"] and all(r.synthetic for r in rows)
    assert all(r.raw_sha256 == sha256_hex(r.raw_canonical) for r in rows)
    st = state(session, c)
    assert st.cursor is None and st.watermark and st.consecutive_failures == 0 and st.total_ingested == exp["valid_unique"]
    again, _ = sync(session, world, c)
    assert (again.ingested, again.duplicates) == (0, exp["valid_unique"] + exp["duplicates"]) and session.query(TelemetryEvent).count() == exp["valid_unique"]
    assert cs.health(session, c, state(session, c))["status"] == "healthy"
    assert session.query(AuditRecord).filter_by(action="connector.sync").count() == 2
    assert audit.verify_chain(session, world["org"].id)["ok"]


def test_stored_events_cannot_be_edited(session, world):
    c = mk(session, world)
    sync(session, world, c)
    e = session.query(TelemetryEvent).first()
    e.summary = "tampered"
    with pytest.raises(PermissionError):
        session.commit()
    session.rollback()


def test_checkpoint_and_resume(session, world):
    c = mk(session, world)
    r1, _ = sync(session, world, c, max_pages=1)
    assert r1.status == "partial" and r1.pages == 1 and state(session, c).cursor == "cursor-2"
    assert cs.health(session, c, state(session, c))["status"] == "healthy"
    r2, _ = sync(session, world, c)
    assert r2.status == "completed" and r2.pages == 1 and state(session, c).cursor is None
    assert session.query(TelemetryEvent).count() == 4 and r1.ingested + r2.ingested == 4 and r2.duplicates == 1  # the duplicate spans the two runs


def test_cursor_loops_are_detected(session, world):
    c = mk(session, world)
    ev = load_fixture(ADAPTERS["okta_system_log"])["pages"][0]["events"][:1]
    link = {"link": '<https://x/api/v1/logs?after=loop>; rel="next"'}
    run, _ = sync(session, world, c, transport=ScriptedTransport(ADAPTERS["okta_system_log"], [resp(200, link, json.dumps(ev).encode())] * 6))
    assert run.status == "failed" and run.error_kind == "bad_request" and "cursor loop" in run.error and run.pages == 2


def test_event_level_errors_do_not_stop_a_sync(session, world):
    c = mk(session, world, "defender_endpoint_alerts")
    run, _ = sync(session, world, c)
    assert run.status == "completed" and run.event_errors == 1 and run.ingested == 3
    assert "missing id" in run.samples[0]["error"]


# ---------------------------------------------------------------- retries, rate limits, failures, health
def test_transient_errors_are_retried_with_backoff(session, world):
    c = mk(session, world)
    run, clock = sync(session, world, c, transport=ScriptedTransport(ADAPTERS["okta_system_log"], [resp(500), resp(503)]))
    assert run.status == "completed" and run.retries == 2 and clock.sleeps == [0.5, 1.0] and run.waited_ms >= 1500 and run.ingested == 4


def test_retry_after_is_honored_on_429(session, world):
    c = mk(session, world)
    run, clock = sync(session, world, c, transport=ScriptedTransport(ADAPTERS["okta_system_log"], [resp(429, {"Retry-After": "2"})]))
    assert run.status == "completed" and clock.sleeps == [2.0] and run.retries == 1


def test_failures_accumulate_into_health_and_success_resets_it(session, world):
    c = mk(session, world)
    adapter = ADAPTERS["okta_system_log"]
    seen = []
    for _ in range(3):
        run, _ = sync(session, world, c, transport=ScriptedTransport(adapter, [resp(503)] * 4))
        assert run.status == "failed" and run.error_kind == "transient" and run.retries == 3
        seen.append(cs.health(session, c, state(session, c)))
    assert [h["status"] for h in seen] == ["degraded", "degraded", "failing"] and seen[2]["consecutive_failures"] == 3
    ok, _ = sync(session, world, c)
    h = cs.health(session, c, state(session, c))
    assert ok.status == "completed" and h["status"] == "healthy" and h["consecutive_failures"] == 0 and h["last_error_kind"] is None


def test_auth_errors_are_not_retried_and_need_a_person(session, world):
    c = mk(session, world)
    t = ScriptedTransport(ADAPTERS["okta_system_log"], [resp(401)])
    run, clock = sync(session, world, c, transport=t)
    assert run.status == "failed" and run.error_kind == "auth" and run.retries == 0 and t.calls == 1 and clock.sleeps == []
    h = cs.health(session, c, state(session, c))
    assert h["status"] == "failing" and "needs a person" in h["reason"]


def test_rate_limiter_paces_requests(session, world):
    c = mk(session, world, config={"rate_per_s": 1, "burst": 1})
    run, clock = sync(session, world, c)
    assert run.status == "completed" and clock.sleeps == [pytest.approx(1.0)] and run.waited_ms == 1000


def test_health_states_and_registry_hints(session, world):
    c = mk(session, world)
    an = world["analyst"]
    h = lambda at=None: cs.health(session, c, state(session, c), at)  # noqa: E731
    assert h()["status"] == "never_run"
    sync(session, world, c)
    assert h()["status"] == "healthy"
    assert h(dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=3))["status"] == "stale"
    ds.upsert_telemetry(session, an, "okta", "identity", "degraded")
    assert "registry marks 'okta' degraded" in h()["registry_hint"]
    ds.upsert_telemetry(session, an, "okta", "identity", "active")
    assert h()["registry_hint"] is None
    assert "marks 'okta' active but this connector is stale" in h(dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=3))["registry_hint"]
    cs.set_enabled(session, world["security_admin"], c.id, False)
    assert h()["status"] == "disabled"
    with pytest.raises(svc.Conflict, match="disabled"):
        sync(session, world, c)
    with pytest.raises(svc.Forbidden):
        cs.set_enabled(session, an, c.id, True)


def test_sync_permissions(session, world):
    c = mk(session, world)
    for who in ("viewer", "agent", "approver"):
        with pytest.raises(svc.Forbidden):
            sync(session, world, c, by=who)
    for who in ("analyst", "incident_commander", "security_admin"):
        assert sync(session, world, c, by=who)[0].status == "completed"
    assert cs.connector_detail(session, world["viewer"], c.id)["runs"]  # health and runs are readable
    assert [r["status"] for r in cs.list_runs(session, world["viewer"], c.id)] == ["completed"] * 3


# ---------------------------------------------------------------- live HTTP path against a local test double
def okta_pages():
    ev = [e for p in load_fixture(ADAPTERS["okta_system_log"])["pages"] for e in p["events"]]
    uniq = {e["uuid"]: e for e in ev if "published" in e}
    e = list(uniq.values())
    return [e[:2], e[2:]]


def live_connector(s, w, srv):
    return mk(s, w, name="okta-live", mode="live", config={"base_url": srv.url}, secret_ref="okta-prod")


def test_live_sync_over_real_http(session, world, live):
    with OktaServer(okta_pages(), token=SECRET) as srv:
        c = live_connector(session, world, srv)
        run, _ = sync(session, world, c, secret_store=DictStore({"okta-prod": SECRET}))
        assert run.status == "completed" and run.synthetic is False and run.pages == 3 and run.ingested == 4
        assert [r["params"].get("after") for r in srv.requests] == [None, "1", "2"] and {r["auth"] for r in srv.requests} == {f"SSWS {SECRET}"}
        assert "since" not in srv.requests[0]["params"]
        wm = state(session, c).watermark
        again, _ = sync(session, world, c, secret_store=DictStore({"okta-prod": SECRET}))
        assert srv.requests[3]["params"]["since"] == wm and again.ingested == 0
        assert all(not r.synthetic for r in session.query(TelemetryEvent).all())


def test_live_rate_limit_and_server_errors_are_retried(session, world, live):
    with OktaServer(okta_pages(), token=SECRET) as srv:
        srv.script = [(429, {"Retry-After": "1"}, b"{}"), (500, {}, b"oops")]
        c = live_connector(session, world, srv)
        run, clock = sync(session, world, c, secret_store=DictStore({"okta-prod": SECRET}))
        assert run.status == "completed" and run.retries == 2 and clock.sleeps == [1.0, 1.0]  # Retry-After, then attempt-2 backoff


def test_live_auth_failure_never_leaks_the_secret(session, world, live):
    with OktaServer(okta_pages(), token="the-real-token") as srv:
        c = live_connector(session, world, srv)
        run, _ = sync(session, world, c, secret_store=DictStore({"okta-prod": SECRET}))  # server rejects and echoes the header
        assert run.status == "failed" and run.error_kind == "auth" and run.retries == 0 and len(srv.requests) == 1
        assert SECRET not in (run.error or "")
        h = cs.health(session, c, state(session, c))
        assert h["status"] == "failing" and SECRET not in json.dumps(h, default=str)


def test_missing_secret_fails_before_any_network_call(session, world, live):
    with OktaServer(okta_pages()) as srv:
        c = live_connector(session, world, srv)
        run, _ = sync(session, world, c, secret_store=DictStore())
        assert run.status == "failed" and run.error_kind == "config" and "REDWING_SECRET_OKTA_PROD" in run.error and srv.requests == []


def test_live_host_policy_is_enforced_at_sync_time_too(session, world, live, monkeypatch):
    with OktaServer(okta_pages()) as srv:
        c = live_connector(session, world, srv)
        monkeypatch.setattr(settings, "connector_allowed_hosts", "somewhere.else")
        run, _ = sync(session, world, c, secret_store=DictStore({"okta-prod": SECRET}))
        assert run.status == "failed" and run.error_kind == "config" and "default-deny" in run.error and srv.requests == []


def test_secret_value_is_never_stored_anywhere(session, world, live):
    hostile = {"uuid": SECRET, "eventType": "x", "actor": {"alternateId": "a@b.test"}}  # malformed: its id is the secret
    with OktaServer([okta_pages()[0] + [hostile]], token=SECRET) as srv:
        c = live_connector(session, world, srv)
        run, _ = sync(session, world, c, secret_store=DictStore({"okta-prod": SECRET}))
        assert run.event_errors == 1 and run.samples[0]["event_hint"] == "[REDACTED]"
    dump = ""
    for t in ("connector_configs", "connector_states", "sync_runs", "telemetry_events", "audit_records"):
        dump += " ".join(str(r) for r in session.execute(text(f"select * from {t}")).all())
    assert SECRET not in dump and "okta-prod" in dump


# ---------------------------------------------------------------- telemetry browsing, evidence, alert -> incident
def populated(s, w):
    for a in ("okta_system_log", "defender_endpoint_alerts", "elastic_security_alerts", "aws_cloudtrail"):
        sync(s, w, mk(s, w, a))


def event(s, w, **match):
    return next(e for e in cs.list_events(s, w["analyst"], limit=500) if all(e[k] == v for k, v in match.items()))


def test_event_search_filters_and_access(session, world):
    populated(session, world)
    an = world["analyst"]
    allv = cs.list_events(session, an, limit=500)
    assert len(allv) == 4 + 3 + 3 + 4
    assert {e["entity"] for e in cs.list_events(session, an, entity="host:ws-17.acme.test")} == {"host:ws-17.acme.test"}
    alerts = cs.list_events(session, an, alerts_only=True)
    assert len(alerts) == 6 and all(e["alert"] for e in alerts)
    assert [e["source_system"] for e in cs.list_events(session, an, q="credential dumping")] == ["defender"]
    t0 = dt.datetime(2026, 11, 1, 12, 5, tzinfo=dt.timezone.utc)
    assert all(dt.datetime.fromisoformat(e["event_ts"]) >= t0 for e in cs.list_events(session, an, since=t0))
    assert all(dt.datetime.fromisoformat(e["event_ts"]) <= t0 for e in cs.list_events(session, an, until=t0))
    assert [e["event_ts"] for e in allv] == sorted((e["event_ts"] for e in allv), reverse=True)
    assert len(cs.list_events(session, world["agent"], limit=2)) == 2
    for who in ("viewer", "approver", "compliance_legal"):
        with pytest.raises(svc.Forbidden):
            cs.list_events(session, world[who])
    assert cs.list_events(session, world["other_admin"]) == []


def test_attach_events_as_evidence_preserves_provenance(session, world):
    populated(session, world)
    an = world["analyst"]
    inc = svc.create_incident(session, an, "Manual incident", "identity", synthetic=True)
    e = event(session, world, source_system="cloudtrail", event_type="cloudtrail.amazonaws.com:StopLogging")
    ids = cs.attach_to_incident(session, an, inc.id, [uuid.UUID(e["id"])])
    ev = session.get(Evidence, uuid.UUID(ids[0]))
    assert ev.raw_sha256 == e["raw_sha256"] and ev.raw_ref == f"telemetry://{e['id']}" and ev.collection_method == "connector:aws_cloudtrail-demo"
    assert ev.normalized["mitre_technique"] == "T1562.008" and ev.is_synthetic and ev.source_event_id == e["source_event_id"]
    assert cs.attach_to_incident(session, an, inc.id, [uuid.UUID(e["id"])]) == ids  # idempotent
    assert svc.verify_evidence(session, an, inc.id)["ok"]
    for bad in ([], [uuid.uuid4()]):
        with pytest.raises((svc.Invalid, svc.NotFound)):
            cs.attach_to_incident(session, an, inc.id, bad)
    with pytest.raises(svc.Forbidden):
        cs.attach_to_incident(session, world["viewer"], inc.id, [uuid.UUID(e["id"])])
    with pytest.raises(svc.NotFound):
        cs.attach_to_incident(session, world["other_admin"], inc.id, [uuid.UUID(e["id"])])


def test_an_alert_creates_an_incident_with_the_alert_as_first_evidence(session, world):
    populated(session, world)
    an = world["analyst"]
    a = event(session, world, source_system="defender", mitre_technique="T1003")
    inc = cs.create_incident_from_alert(session, an, uuid.UUID(a["id"]))
    assert inc.stage == "alert_received" and inc.severity is None and inc.category == "endpoint" and inc.is_synthetic and "Suspicious credential dumping" in inc.title
    ev = session.query(Evidence).filter_by(incident_id=inc.id).one()
    assert ev.source_system == "defender" and ev.normalized["mitre_technique"] == "T1003" and ev.normalized["severity_hint"] == "high" and ev.raw_sha256 == a["raw_sha256"]
    assert session.query(AuditRecord).filter_by(action="incident.created_from_alert").count() == 1
    with pytest.raises(svc.Conflict, match=str(inc.id)):
        cs.create_incident_from_alert(session, an, uuid.UUID(a["id"]))  # a re-delivered alert does not open a second incident
    raw = event(session, world, source_system="okta")
    with pytest.raises(svc.Conflict, match="raw telemetry"):
        cs.create_incident_from_alert(session, an, uuid.UUID(raw["id"]))
    es = event(session, world, source_system="elastic")
    assert cs.create_incident_from_alert(session, world["agent"], uuid.UUID(es["id"])).category == "alert"  # a source that spans domains
    with pytest.raises(svc.Forbidden):
        cs.create_incident_from_alert(session, world["viewer"], uuid.UUID(a["id"]))
    with pytest.raises(svc.NotFound):
        cs.create_incident_from_alert(session, world["other_admin"], uuid.UUID(a["id"]))
    # the new incident is a normal incident: severity is assessed by people, and the alert's technique feeds detection gaps
    from tests.conftest import HIGH
    assert svc.assess_severity(session, an, inc.id, HIGH).severity == 1
    ds.upsert_telemetry(session, an, "defender", "endpoint", "active")
    gap = next(g for g in ds.coverage(session, an)["gaps"] if g["technique"] == "T1003")
    assert gap["domain"] == "endpoint" and gap["incidents"] == [str(inc.id)] and gap["priority"] == 1


def test_self_test_and_isolation(session, world):
    c = mk(session, world, "elastic_security_alerts")
    out = cs.self_test(session, world["viewer"], c.id)
    assert out["passed"] and len(out["checks"]) >= 10 and "SYNTHETIC" in out["note"]
    o = world["other_admin"]
    for call in (lambda: cs.get_connector(session, o, c.id), lambda: cs.connector_detail(session, o, c.id), lambda: sync(session, world, c, by="other_admin"),
                 lambda: cs.self_test(session, o, c.id), lambda: cs.list_runs(session, o, c.id)):
        with pytest.raises(svc.NotFound):
            call()
    assert cs.list_connectors(session, o) == []
