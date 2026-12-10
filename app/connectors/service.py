from __future__ import annotations

import datetime as dt
import json
import random
import re
import time
import uuid
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import services as svc
from app.config import settings as app_settings
from app.connectors.adapters import ADAPTERS
from app.connectors.base import Adapter, ConnectorError, ErrorKind, Request, SchemaError
from app.connectors.contract import load_fixture, run_contract_checks
from app.connectors.runtime import (
    Auth, EnvSecretStore, FixtureTransport, HttpTransport, Redactor, RetryPolicy, RetryStats, SecretStore, TokenBucket, call_with_retry,
    check_host, raise_for_status,
)
from app.domain import audit
from app.domain.evidence import canonicalize, sha256_hex
from app.models import (
    ConnectorConfig, ConnectorState, Evidence, Incident, SyncRun, TelemetryEvent, TelemetrySource, User, aware, now,
)
from app.services import Conflict, Invalid, NotFound, _require, get_incident

SETTING_KEYS = {"base_url", "page_size", "source_system", "rate_per_s", "burst"}
SECRET_REF = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_RAW_BYTES = 256 * 1024
CATEGORY = {"identity": "identity", "cloud": "cloud", "endpoint": "endpoint"}


def list_adapters() -> list[dict]:
    return [{"name": a.name, "kind": a.kind, "domain": a.domain, "source_system": a.source_system, "live_supported": a.live_supported,
             "produces_alerts": getattr(a, "alerts", False), "schema_note": a.schema_note} for a in ADAPTERS.values()]


def get_connector(session: Session, actor: User, connector_id: uuid.UUID) -> ConnectorConfig:
    c = session.scalars(select(ConnectorConfig).where(ConnectorConfig.id == connector_id, ConnectorConfig.org_id == actor.org_id)).first()
    if not c:
        raise NotFound("connector not found")
    return c


def _state(session: Session, conn: ConnectorConfig) -> ConnectorState:
    return session.get(ConnectorState, conn.id)


def _source_system(conn: ConnectorConfig, adapter: Adapter) -> str:
    return conn.settings.get("source_system") or adapter.source_system


def create_connector(session: Session, actor: User, name: str, adapter_name: str, mode: str, config: dict | None = None,
                     secret_ref: str | None = None, expected_interval_s: int = 3600) -> ConnectorConfig:
    _require(session, actor, "connector.manage")
    adapter = ADAPTERS.get(adapter_name)
    if not adapter:
        raise Invalid(f"unknown adapter; choose one of {sorted(ADAPTERS)}")
    if mode not in ("fixture", "live"):
        raise Invalid("mode must be fixture or live")
    config = dict(config or {})
    if set(config) - SETTING_KEYS:
        raise Invalid(f"unknown settings: {sorted(set(config) - SETTING_KEYS)}; allowed: {sorted(SETTING_KEYS)}. Credentials are never settings.")
    if not (3 <= len(name.strip()) <= 80) or not (60 <= expected_interval_s <= 7 * 86400):
        raise Invalid("name must be 3-80 characters and the expected interval 60 seconds to 7 days")
    for k in ("page_size", "burst"):
        if k in config and not (isinstance(config[k], int) and 1 <= config[k] <= 1000):
            raise Invalid(f"{k} must be an integer from 1 to 1000")
    if "rate_per_s" in config and not (isinstance(config["rate_per_s"], (int, float)) and 0 < config["rate_per_s"] <= 100):
        raise Invalid("rate_per_s must be between 0 and 100")
    if mode == "live":
        if not adapter.live_supported:
            raise Invalid(f"{adapter.name} has no live mode in this release; use fixture mode")
        if not config.get("base_url") or not secret_ref:
            raise Invalid("live mode needs settings.base_url and a secret_ref")
        try:
            check_host(config["base_url"])
        except ConnectorError as e:
            raise Invalid(str(e))
    if secret_ref is not None and not SECRET_REF.match(secret_ref):
        raise Invalid("secret_ref must be 1-64 characters of letters, digits, . _ -")
    if session.scalars(select(ConnectorConfig.id).where(ConnectorConfig.org_id == actor.org_id, ConnectorConfig.name == name.strip())).first():
        raise Conflict("a connector with that name already exists")
    c = ConnectorConfig(org_id=actor.org_id, name=name.strip(), adapter=adapter_name, mode=mode, settings=config, secret_ref=secret_ref,
                        expected_interval_s=expected_interval_s, created_by=actor.id)
    session.add(c)
    session.flush()
    session.add(ConnectorState(connector_id=c.id, org_id=actor.org_id))
    audit.record(session, actor.org_id, actor.id, "connector.created", "connector", c.id, {"name": c.name, "adapter": adapter_name, "mode": mode, "secret_ref": secret_ref})
    session.commit()
    return c


def set_enabled(session: Session, actor: User, connector_id: uuid.UUID, enabled: bool) -> ConnectorConfig:
    c = get_connector(session, actor, connector_id)
    _require(session, actor, "connector.manage", "connector", c.id)
    c.enabled = enabled
    audit.record(session, actor.org_id, actor.id, "connector.enabled" if enabled else "connector.disabled", "connector", c.id, {})
    session.commit()
    return c


# ------------------------------------------------------------------ health
def health(session: Session, conn: ConnectorConfig, state: ConnectorState, at: dt.datetime | None = None) -> dict:
    at = at or now()
    if not conn.enabled:
        status, reason = "disabled", "connector is disabled"
    elif state.last_attempt_at is None:
        status, reason = "never_run", "no sync has been attempted"
    elif state.consecutive_failures and state.last_error_kind in ("auth", "config"):
        status, reason = "failing", f"{state.last_error_kind} error needs a person to fix it: {state.last_error}"
    elif state.consecutive_failures >= 3:
        status, reason = "failing", f"{state.consecutive_failures} consecutive failures: {state.last_error}"
    elif state.consecutive_failures:
        status, reason = "degraded", f"last sync failed: {state.last_error}"
    elif state.last_success_at is None or aware(state.last_success_at) < at - dt.timedelta(seconds=2 * conn.expected_interval_s):
        status, reason = "stale", f"no successful sync within 2x the expected interval ({conn.expected_interval_s}s)"
    else:
        status, reason = "healthy", "last sync succeeded"
    name = _source_system(conn, ADAPTERS[conn.adapter])
    reg = session.scalars(select(TelemetrySource).where(TelemetrySource.org_id == conn.org_id, TelemetrySource.name == name)).first()
    hint = None
    if reg and status in ("failing", "stale") and reg.status == "active":
        hint = f"telemetry registry marks '{name}' active but this connector is {status}; a person should review the registry"
    elif reg and status == "healthy" and reg.status in ("degraded", "absent"):
        hint = f"connector is healthy but the registry marks '{name}' {reg.status}; update it if the problem is resolved"
    return {"status": status, "reason": reason, "consecutive_failures": state.consecutive_failures, "last_attempt_at": state.last_attempt_at,
            "last_success_at": state.last_success_at, "last_error_kind": state.last_error_kind, "expected_interval_s": conn.expected_interval_s,
            "registry_status": reg.status if reg else None, "registry_hint": hint}


def view(session: Session, conn: ConnectorConfig) -> dict:
    st = _state(session, conn)
    a = ADAPTERS[conn.adapter]
    return {"id": str(conn.id), "name": conn.name, "adapter": conn.adapter, "kind": a.kind, "mode": conn.mode, "simulated": conn.mode == "fixture",
            "settings": conn.settings, "secret_ref": conn.secret_ref, "secret_env_var": EnvSecretStore.var(conn.secret_ref) if conn.secret_ref else None,
            "enabled": conn.enabled, "source_system": _source_system(conn, a), "total_ingested": st.total_ingested, "resume_cursor_set": st.cursor is not None,
            "health": health(session, conn, st)}


def list_connectors(session: Session, actor: User) -> list[dict]:
    _require(session, actor, "connector.read")
    return [view(session, c) for c in session.scalars(select(ConnectorConfig).where(ConnectorConfig.org_id == actor.org_id).order_by(ConnectorConfig.name))]


def connector_detail(session: Session, actor: User, connector_id: uuid.UUID) -> dict:
    c = get_connector(session, actor, connector_id)
    _require(session, actor, "connector.read", "connector", c.id)
    runs = session.scalars(select(SyncRun).where(SyncRun.connector_id == c.id).order_by(SyncRun.started_at.desc(), SyncRun.id).limit(20))
    return {**view(session, c), "runs": [run_view(r) for r in runs]}


def run_view(r: SyncRun) -> dict:
    return {"id": str(r.id), "status": r.status, "pages": r.pages, "fetched": r.fetched, "ingested": r.ingested, "duplicates": r.duplicates,
            "event_errors": r.event_errors, "retries": r.retries, "waited_ms": r.waited_ms, "error_kind": r.error_kind, "error": r.error,
            "samples": r.samples, "synthetic": r.synthetic, "started_at": r.started_at, "finished_at": r.finished_at}


# ------------------------------------------------------------------ sync
def run_sync(session: Session, actor: User, connector_id: uuid.UUID, *, transport=None, secret_store: SecretStore | None = None,
             sleeper: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time,
             rng: random.Random | None = None, retry: RetryPolicy | None = None, max_pages: int | None = None, max_events: int | None = None,
             now_fn: Callable[[], dt.datetime] = now) -> SyncRun:
    conn = get_connector(session, actor, connector_id)
    _require(session, actor, "connector.sync", "connector", conn.id)
    if not conn.enabled:
        raise Conflict("connector is disabled")
    adapter, state = ADAPTERS[conn.adapter], _state(session, conn)
    live = conn.mode == "live"
    run = SyncRun(org_id=actor.org_id, connector_id=conn.id, triggered_by=actor.id, synthetic=not live, started_at=now_fn())
    session.add(run)
    state.last_attempt_at = run.started_at
    session.commit()  # the run exists durably before any work; a failure only discards the page in flight
    max_pages, max_events = max_pages or app_settings.connector_max_pages, max_events or app_settings.connector_max_events
    stats, source, auth, throttled = RetryStats(), _source_system(conn, adapter), None, 0.0
    seen_cursors: set = set()
    cursor = state.cursor
    status = "completed"
    try:
        if live:
            check_host(conn.settings.get("base_url", ""))
            auth = Auth(adapter.auth_scheme, conn.secret_ref, secret_store or EnvSecretStore())
            auth.resolve()  # fail fast on a missing secret, before any network call
            transport = transport or HttpTransport()
        else:
            transport = transport or FixtureTransport(adapter, load_fixture(adapter)["pages"])
        limiter = TokenBucket(float(conn.settings.get("rate_per_s", 5)), int(conn.settings.get("burst", 5)), clock=clock, sleeper=sleeper)
        policy = retry or RetryPolicy()
        while True:
            if run.pages >= max_pages or run.ingested + run.duplicates >= max_events:
                status = "partial"
                break
            if cursor in seen_cursors:
                raise ConnectorError(ErrorKind.BAD_REQUEST, "the remote API returned a cursor that was already used (cursor loop)")
            seen_cursors.add(cursor)
            throttled += limiter.acquire()

            def fetch():
                req = adapter.build_request(conn.settings, cursor, state.watermark) if live else Request("GET", "https://fixture.invalid", cursor=cursor)
                if auth:
                    req = auth.apply(req)
                resp = transport.send(req)
                raise_for_status(resp, wall)
                return adapter.parse_response(resp)

            page = call_with_retry(fetch, policy, stats, sleeper=sleeper, rng=rng, clock=clock)
            run.pages += 1
            run.fetched += len(page.events)
            _store_page(session, actor, conn, adapter, source, state, run, page.events, not live, auth)
            state.cursor = page.next_cursor  # checkpoint: the next run resumes here if this one is interrupted
            session.commit()
            cursor = page.next_cursor
            if cursor is None:
                break
        run.status = status
        state.cursor = cursor if status == "partial" else None
        state.last_success_at, state.consecutive_failures, state.last_error_kind, state.last_error = now_fn(), 0, None, None
    except ConnectorError as e:
        session.rollback()
        _fail(session, run, state, e.kind.value, str(e), auth, now_fn)
    except Exception as e:  # noqa: BLE001 - never leak internals or a secret through an unexpected error
        session.rollback()
        _fail(session, run, state, "internal", f"unexpected {type(e).__name__}", auth, now_fn)
    finally:
        run.retries, run.waited_ms = stats.retries, int((stats.waited_s + throttled) * 1000)
        run.finished_at = now_fn()
        audit.record(session, actor.org_id, actor.id, "connector.sync", "connector", conn.id,
                     {"run": str(run.id), "status": run.status, "pages": run.pages, "ingested": run.ingested, "duplicates": run.duplicates,
                      "event_errors": run.event_errors, "error_kind": run.error_kind, "simulated": not live})
        session.commit()
    return run


def _fail(session: Session, run: SyncRun, state: ConnectorState, kind: str, message: str, auth: Auth | None, now_fn):
    clean = Redactor(auth.secrets() if auth else [])(message)
    run.status, run.error_kind, run.error = "failed", kind, clean
    state.consecutive_failures += 1
    state.last_error_kind, state.last_error = kind, clean


def _store_page(session, actor, conn, adapter, source, state, run, events, synthetic, auth):
    redact = Redactor(auth.secrets() if auth else [])
    good: list[tuple] = []
    for raw in events:
        try:
            canon = canonicalize(raw)
            if len(canon.encode()) > MAX_RAW_BYTES:
                raise SchemaError("event is larger than 256 KB")
            n = adapter.normalize(raw)
            good.append((n, canon))
        except SchemaError as e:
            run.event_errors += 1
            if len(run.samples) < 5:
                run.samples = [*run.samples, {"error": redact(str(e)), "event_hint": redact(str(raw.get("uuid") or raw.get("eventID") or raw.get("id") or raw.get("_id") or "unknown"))[:80] if isinstance(raw, dict) else "unknown"}]
        except Exception as e:  # noqa: BLE001
            run.event_errors += 1
            if len(run.samples) < 5:
                run.samples = [*run.samples, {"error": f"unexpected {type(e).__name__} while normalizing", "event_hint": "unknown"}]
    ids = [n.source_event_id for n, _ in good]
    have = set(session.scalars(select(TelemetryEvent.source_event_id).where(
        TelemetryEvent.org_id == conn.org_id, TelemetryEvent.source_system == source, TelemetryEvent.source_event_id.in_(ids)))) if ids else set()
    newest = state.watermark
    for n, canon in good:
        if n.source_event_id in have:
            run.duplicates += 1
            continue
        have.add(n.source_event_id)
        session.add(TelemetryEvent(
            org_id=conn.org_id, connector_id=conn.id, source_system=source, source_event_id=n.source_event_id, event_type=n.event_type,
            affected_entity=n.affected_entity, event_ts=n.event_ts, alert=n.alert, severity_hint=n.severity_hint, mitre_technique=n.mitre_technique,
            summary=n.summary, raw_canonical=canon, raw_sha256=sha256_hex(canon), synthetic=synthetic,
            normalized={"domain": adapter.domain, "alert": n.alert, "severity_hint": n.severity_hint, "mitre_technique": n.mitre_technique,
                        "attack_phase": n.attack_phase, "summary": n.summary, **n.fields}))
        run.ingested += 1
        state.total_ingested += 1
        iso = n.event_ts.isoformat()
        newest = iso if not newest or iso > newest else newest
    state.watermark = newest
    session.flush()


def list_runs(session: Session, actor: User, connector_id: uuid.UUID, limit: int = 20) -> list[dict]:
    c = get_connector(session, actor, connector_id)
    _require(session, actor, "connector.read", "connector", c.id)
    return [run_view(r) for r in session.scalars(select(SyncRun).where(SyncRun.connector_id == c.id).order_by(SyncRun.started_at.desc(), SyncRun.id).limit(limit))]


# ------------------------------------------------------------------ telemetry browsing, evidence, alert -> incident
def _event_view(e: TelemetryEvent) -> dict:
    return {"id": str(e.id), "connector_id": str(e.connector_id), "source_system": e.source_system, "source_event_id": e.source_event_id,
            "event_type": e.event_type, "entity": e.affected_entity, "event_ts": aware(e.event_ts).isoformat(), "alert": e.alert,
            "severity_hint": e.severity_hint, "mitre_technique": e.mitre_technique, "summary": e.summary, "synthetic": e.synthetic, "raw_sha256": e.raw_sha256}


def list_events(session: Session, actor: User, *, connector_id: uuid.UUID | None = None, entity: str | None = None, alerts_only: bool = False,
                since: dt.datetime | None = None, until: dt.datetime | None = None, q: str | None = None, limit: int = 100) -> list[dict]:
    _require(session, actor, "telemetry.read")
    stmt = select(TelemetryEvent).where(TelemetryEvent.org_id == actor.org_id)
    if connector_id:
        stmt = stmt.where(TelemetryEvent.connector_id == connector_id)
    if entity:
        stmt = stmt.where(TelemetryEvent.affected_entity == entity)
    if alerts_only:
        stmt = stmt.where(TelemetryEvent.alert.is_(True))
    if since:
        stmt = stmt.where(TelemetryEvent.event_ts >= since)
    if until:
        stmt = stmt.where(TelemetryEvent.event_ts <= until)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where((TelemetryEvent.summary.ilike(like)) | (TelemetryEvent.event_type.ilike(like)) | (TelemetryEvent.affected_entity.ilike(like)))
    return [_event_view(e) for e in session.scalars(stmt.order_by(TelemetryEvent.event_ts.desc(), TelemetryEvent.id).limit(max(1, min(limit, 500))))]


def _event(session: Session, actor: User, event_id: uuid.UUID) -> TelemetryEvent:
    e = session.scalars(select(TelemetryEvent).where(TelemetryEvent.id == event_id, TelemetryEvent.org_id == actor.org_id)).first()
    if not e:
        raise NotFound("telemetry event not found")
    return e


def _to_evidence(session: Session, actor: User, incident: Incident, e: TelemetryEvent) -> Evidence:
    existing = session.scalars(select(Evidence).where(Evidence.incident_id == incident.id, Evidence.org_id == actor.org_id,
                                                      Evidence.source_system == e.source_system, Evidence.source_event_id == e.source_event_id)).first()
    if existing:
        return existing
    conn = session.get(ConnectorConfig, e.connector_id)
    return svc.add_evidence(session, actor, incident.id, source_system=e.source_system, source_event_id=e.source_event_id, event_type=e.event_type,
                            affected_entity=e.affected_entity, event_ts=aware(e.event_ts), raw=json.loads(e.raw_canonical), raw_ref=f"telemetry://{e.id}",
                            normalized=e.normalized, collection_method=f"connector:{conn.name if conn else 'unknown'}", confidence=0.5, synthetic=e.synthetic)


def attach_to_incident(session: Session, actor: User, incident_id: uuid.UUID, event_ids: list[uuid.UUID]) -> list[str]:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "telemetry.read")
    if not event_ids or len(event_ids) > 200:
        raise Invalid("attach between 1 and 200 events")
    out = []
    for eid in dict.fromkeys(event_ids):
        out.append(str(_to_evidence(session, actor, inc, _event(session, actor, eid)).id))
    return out


def create_incident_from_alert(session: Session, actor: User, event_id: uuid.UUID) -> Incident:
    """An alert becomes an incident at alert_received with the alert attached as its first evidence. Severity stays unassessed."""
    _require(session, actor, "telemetry.read")
    e = _event(session, actor, event_id)
    if not e.alert:
        raise Conflict("this event is raw telemetry, not an alert; attach it to an incident as evidence instead")
    dup = session.scalars(select(Evidence).where(Evidence.org_id == actor.org_id, Evidence.source_system == e.source_system,
                                                 Evidence.source_event_id == e.source_event_id)).first()
    if dup:
        raise Conflict(f"an incident already contains this alert: {dup.incident_id}")
    conn = session.get(ConnectorConfig, e.connector_id)
    domain = e.normalized.get("domain") if e.normalized else None
    inc = svc.create_incident(session, actor, f"{e.source_system}: {e.summary}"[:300], CATEGORY.get(domain, "alert"), synthetic=e.synthetic)
    _to_evidence(session, actor, inc, e)
    audit.record(session, actor.org_id, actor.id, "incident.created_from_alert", "incident", inc.id,
                 {"telemetry_event": str(e.id), "connector": conn.name if conn else None, "severity_hint": e.severity_hint})
    session.commit()
    return inc


def self_test(session: Session, actor: User, connector_id: uuid.UUID) -> dict:
    c = get_connector(session, actor, connector_id)
    _require(session, actor, "connector.read", "connector", c.id)
    checks = run_contract_checks(ADAPTERS[c.adapter])
    passed = all(x["passed"] for x in checks)
    audit.record(session, actor.org_id, actor.id, "connector.self_test", "connector", c.id, {"passed": passed, "checks": len(checks)})
    session.commit()
    return {"adapter": c.adapter, "passed": passed, "checks": checks,
            "note": "Runs against bundled SYNTHETIC fixtures; it proves the adapter matches its fixtures, not a live vendor API."}
