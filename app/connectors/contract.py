"""Connector contract tests. Run against each adapter's bundled SYNTHETIC fixtures: they check parsing, normalization,
error handling and the safety properties every adapter must keep. Passing proves the adapter matches its fixtures,
not that it matches a live vendor API."""
from __future__ import annotations

import copy
import datetime as dt
import json
from importlib import resources

from app.connectors.base import Adapter, ConnectorError, ErrorKind, Request, SchemaError
from app.connectors.runtime import FixtureTransport, Redactor, raise_for_status


def load_fixture(adapter: Adapter) -> dict:
    return json.loads(resources.files("app.connectors").joinpath("fixtures", adapter.fixture_file).read_text())


def _walk(adapter: Adapter, fx: dict) -> list[dict]:
    transport, cursor, seen, raw = FixtureTransport(adapter, fx["pages"]), None, set(), []
    while True:
        if cursor in seen:
            raise ConnectorError(ErrorKind.BAD_REQUEST, "cursor loop")
        seen.add(cursor)
        resp = transport.send(Request("GET", "https://example.invalid", cursor=cursor))
        raise_for_status(resp)
        page = adapter.parse_response(resp)
        raw += page.events
        cursor = page.next_cursor
        if cursor is None:
            return raw


def run_contract_checks(adapter: Adapter) -> list[dict]:
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str = ""):
        checks.append({"name": name, "passed": bool(ok), "detail": detail})

    fx = load_fixture(adapter)
    exp = fx["expected"]
    check("fixtures are labelled SYNTHETIC", str(fx.get("label", "")).startswith("SYNTHETIC"))
    check("fixtures contain no credential-looking text", Redactor()(json.dumps(fx)) == json.dumps(fx))
    try:
        raw = _walk(adapter, fx)
        check("pages parse through the vendor envelope and cursors terminate", len(raw) == exp["raw_events"], f"{len(raw)} events, expected {exp['raw_events']}")
    except Exception as e:  # noqa: BLE001
        check("pages parse through the vendor envelope and cursors terminate", False, f"{type(e).__name__}: {e}")
        return checks
    good, bad, ids = [], 0, []
    for r in raw:
        before = copy.deepcopy(r)
        try:
            n = adapter.normalize(r)
        except SchemaError:
            bad += 1
            continue
        except Exception as e:  # noqa: BLE001
            check("malformed events raise SchemaError, never another exception", False, f"{type(e).__name__}")
            return checks
        good.append(n)
        ids.append(n.source_event_id)
        if r != before:
            check("normalization never mutates the raw event", False)
            return checks
    check("malformed events raise SchemaError, never another exception", bad == exp["malformed"], f"{bad} malformed, expected {exp['malformed']}")
    check("normalization never mutates the raw event", True)
    check("distinct source event ids and duplicate count match", len(set(ids)) == exp["valid_unique"] and len(ids) - len(set(ids)) == exp["duplicates"],
          f"{len(set(ids))} unique, {len(ids) - len(set(ids))} duplicates")
    required = all(n.source_event_id and n.event_type and n.affected_entity and n.summary for n in good)
    check("every normalized event has id, type, entity and summary", required)
    check("event times are timezone-aware UTC", all(n.event_ts.tzinfo is not None and n.event_ts.utcoffset() == dt.timedelta(0) for n in good))
    check("normalization is deterministic", all(adapter.normalize(r) == adapter.normalize(r) for r in raw if _ok(adapter, r)))
    check("technique ids, when present, are well formed", all(n.mitre_technique is None or n.mitre_technique.startswith("T") for n in good))
    if adapter.live_supported:
        req = adapter.build_request({"base_url": "https://example.invalid"}, None, None)
        check("live request is https and carries no credentials", req.url.startswith("https://") and "authorization" not in {k.lower() for k in req.headers}
              and not any("token" in str(k).lower() or "key" in str(k).lower() for k in req.params))
    else:
        try:
            adapter.build_request({"base_url": "https://example.invalid"}, None, None)
            check("unsupported live mode refuses explicitly", False, "build_request returned a request")
        except ConnectorError as e:
            check("unsupported live mode refuses explicitly", e.kind == ErrorKind.CONFIG and "not implemented" in str(e))
    return checks


def _ok(adapter: Adapter, raw: dict) -> bool:
    try:
        adapter.normalize(raw)
        return True
    except SchemaError:
        return False
