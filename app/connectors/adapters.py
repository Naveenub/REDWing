"""Vendor adapters. Every schema below follows the vendor's public documentation as understood when written; none has been
validated against a live tenant. Fixtures are SYNTHETIC (see fixtures/*.json). Only Okta has a live HTTP path, and that path
has only been exercised against a local test server."""
from __future__ import annotations

import datetime as dt
import json
import re
from urllib.parse import parse_qs, urlparse

from app.connectors.base import Adapter, ConnectorError, ErrorKind, NormalizedEvent, Page, Request, Response, SchemaError

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTICS = {"initialaccess": "initial_access", "execution": "execution", "persistence": "persistence", "privilegeescalation": "privilege_escalation",
           "defenseevasion": "defense_evasion", "credentialaccess": "credential_access", "discovery": "discovery", "lateralmovement": "lateral_movement",
           "collection": "collection", "commandandcontrol": "command_and_control", "exfiltration": "exfiltration", "impact": "impact"}


def ts(value, field: str) -> dt.datetime:
    if not isinstance(value, str):
        raise SchemaError(f"{field} is missing or not an ISO-8601 string")
    try:
        d = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise SchemaError(f"{field} is not a valid ISO-8601 timestamp")
    if d.tzinfo is None:
        raise SchemaError(f"{field} has no timezone")
    return d.astimezone(dt.timezone.utc)


def need(d: dict, *path: str, what: str | None = None):
    cur = d
    for p in path:
        if not isinstance(cur, dict) or cur.get(p) in (None, ""):
            raise SchemaError(f"missing {what or '.'.join(path)}")
        cur = cur[p]
    return cur


def flat_get(d: dict, dotted: str):
    if dotted in d:
        return d[dotted]
    cur = d
    for p in dotted.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def _json(resp: Response, what: str):
    try:
        return json.loads(resp.body)
    except ValueError:
        raise SchemaError(f"{what} response is not valid JSON")


def _technique(v) -> str | None:
    return v if isinstance(v, str) and TECHNIQUE.match(v) else None


# ------------------------------------------------------------------ Okta System Log (identity) - live path implemented
class OktaSystemLog(Adapter):
    name, kind, domain, source_system = "okta_system_log", "identity", "identity", "okta"
    live_supported, auth_scheme = True, "SSWS"
    fixture_file = "okta_system_log.json"
    schema_note = "GET /api/v1/logs with SSWS token; cursor from the Link rel=next header. Live path verified only against a local test server."

    def build_request(self, settings, cursor, watermark):
        size = max(1, min(int(settings.get("page_size", 100)), 1000))
        params = {"limit": size, "sortOrder": "ASCENDING"}
        if cursor:
            params["after"] = cursor
        elif watermark:
            params["since"] = watermark
        return Request("GET", settings["base_url"].rstrip("/") + "/api/v1/logs", params, {"Accept": "application/json"}, None, cursor)

    def parse_response(self, resp):
        data = _json(resp, "Okta")
        if not isinstance(data, list):
            raise SchemaError("Okta logs response must be a JSON array")
        nxt = None
        m = re.search(r'<([^>]+)>\s*;\s*rel="next"', resp.headers.get("link", ""))
        if m and data:  # an empty page ends the stream
            nxt = (parse_qs(urlparse(m.group(1)).query).get("after") or [None])[0]
        return Page(data, nxt)

    def encode_fixture_page(self, events, next_cursor):
        link = f'<https://example.invalid/api/v1/logs?after={next_cursor}&limit=100>; rel="next"' if next_cursor else ""
        return Response(200, {"content-type": "application/json", **({"link": link} if link else {})}, json.dumps(events).encode())

    def normalize(self, raw):
        uid = need(raw, "uuid")
        published = ts(raw.get("published"), "published")
        etype = need(raw, "eventType")
        actor = need(raw, "actor", what="actor")
        who = actor.get("alternateId") or actor.get("id")
        if not who:
            raise SchemaError("missing actor.alternateId or actor.id")
        kind = str(actor.get("type", "User")).lower()
        outcome = (raw.get("outcome") or {}).get("result")
        return NormalizedEvent(uid, etype, f"{kind}:{who}", published, raw.get("displayMessage") or f"{etype} ({outcome or 'no outcome'})",
                               severity_hint=(raw.get("severity") or "").lower() or None,
                               fields={"outcome": outcome, "reason": (raw.get("outcome") or {}).get("reason"),
                                       "ip": (raw.get("client") or {}).get("ipAddress"), "targets": [t.get("id") for t in raw.get("target") or [] if isinstance(t, dict)]})


# ------------------------------------------------------------------ AWS CloudTrail LookupEvents (cloud) - fixture only
class AwsCloudTrail(Adapter):
    name, kind, domain, source_system = "aws_cloudtrail", "cloud", "cloud", "cloudtrail"
    fixture_file = "aws_cloudtrail.json"
    schema_note = "LookupEvents envelope (Events[].CloudTrailEvent JSON string, NextToken). Live mode needs SigV4 signing and is NOT implemented."
    _MITRE = {"CreateAccessKey": ("T1098.001", "persistence"), "StopLogging": ("T1562.008", "defense_evasion"), "DeleteTrail": ("T1562.008", "defense_evasion")}  # curated, extend deliberately

    def build_request(self, settings, cursor, watermark):
        raise ConnectorError(ErrorKind.CONFIG, "live mode is not implemented for aws_cloudtrail (requires SigV4 signing); use fixture mode")

    def parse_response(self, resp):
        data = _json(resp, "CloudTrail")
        if not isinstance(data, dict) or not isinstance(data.get("Events"), list):
            raise SchemaError("CloudTrail response needs an Events array")
        events = []
        for e in data["Events"]:
            try:
                events.append(json.loads(e["CloudTrailEvent"]))
            except (KeyError, TypeError, ValueError):
                events.append({"_unparseable_envelope": True, "EventId": (e or {}).get("EventId") if isinstance(e, dict) else None})
        return Page(events, data.get("NextToken") or None)

    def encode_fixture_page(self, events, next_cursor):
        env = [{"EventId": e.get("eventID"), "EventName": e.get("eventName"), "CloudTrailEvent": json.dumps(e)} for e in events]
        return Response(200, {"content-type": "application/x-amz-json-1.1"}, json.dumps({"Events": env, **({"NextToken": next_cursor} if next_cursor else {})}).encode())

    def normalize(self, raw):
        eid = need(raw, "eventID")
        when = ts(raw.get("eventTime"), "eventTime")
        name = need(raw, "eventName")
        ident = need(raw, "userIdentity", what="userIdentity")
        if ident.get("type") == "IAMUser" and ident.get("userName"):
            entity = f"user:{ident['userName']}"
        elif ident.get("arn"):
            entity = f"principal:{ident['arn']}"
        else:
            raise SchemaError("missing userIdentity.userName or userIdentity.arn")
        tech, phase = self._MITRE.get(name, (None, None))
        return NormalizedEvent(eid, f"{raw.get('eventSource', 'aws')}:{name}", entity, when, f"{name} by {entity}" + (f" (error {raw['errorCode']})" if raw.get("errorCode") else ""),
                               mitre_technique=tech, attack_phase=phase,
                               fields={"region": raw.get("awsRegion"), "ip": raw.get("sourceIPAddress"), "error": raw.get("errorCode"), "access_key": ident.get("accessKeyId")})


# ------------------------------------------------------------------ Microsoft Defender for Endpoint alerts (edr) - fixture only
class DefenderEndpoint(Adapter):
    name, kind, domain, source_system = "defender_endpoint_alerts", "edr", "endpoint", "defender"
    alerts = True
    fixture_file = "defender_endpoint_alerts.json"
    schema_note = "Alerts list (value[], @odata.nextLink). Live mode needs OAuth2 client credentials and is NOT implemented."

    def build_request(self, settings, cursor, watermark):
        raise ConnectorError(ErrorKind.CONFIG, "live mode is not implemented for defender_endpoint_alerts (requires OAuth2 client credentials); use fixture mode")

    def parse_response(self, resp):
        data = _json(resp, "Defender")
        if not isinstance(data, dict) or not isinstance(data.get("value"), list):
            raise SchemaError("Defender response needs a value array")
        return Page(data["value"], data.get("@odata.nextLink") or None)

    def encode_fixture_page(self, events, next_cursor):
        body = {"@odata.context": "https://example.invalid/api/$metadata#Alerts", "value": events, **({"@odata.nextLink": next_cursor} if next_cursor else {})}
        return Response(200, {"content-type": "application/json"}, json.dumps(body).encode())

    def normalize(self, raw):
        aid = need(raw, "id")
        when = ts(raw.get("alertCreationTime"), "alertCreationTime")
        host = raw.get("computerDnsName") or raw.get("machineId")
        if not host:
            raise SchemaError("missing computerDnsName or machineId")
        tech = next((t for t in (raw.get("mitreTechniques") or []) if _technique(t)), None)
        return NormalizedEvent(aid, f"defender:{raw.get('category', 'alert')}", f"host:{host}", when, need(raw, "title"), alert=True,
                               severity_hint=(raw.get("severity") or "").lower() or None, mitre_technique=tech,
                               attack_phase=TACTICS.get(re.sub(r"[^a-z]", "", str(raw.get("category", "")).lower())),
                               fields={"status": raw.get("status"), "incident_id": raw.get("incidentId")})


# ------------------------------------------------------------------ Elastic Security alerts (siem) - fixture only
class ElasticSecurity(Adapter):
    name, kind, domain, source_system = "elastic_security_alerts", "siem", None, "elastic"
    fixture_file = "elastic_security_alerts.json"
    schema_note = "_search over the security alerts index, paged with search_after. Live mode (ApiKey auth) is NOT implemented."

    def build_request(self, settings, cursor, watermark):
        raise ConnectorError(ErrorKind.CONFIG, "live mode is not implemented for elastic_security_alerts; use fixture mode")

    def parse_response(self, resp):
        data = _json(resp, "Elastic")
        try:
            hits = data["hits"]["hits"]
        except (KeyError, TypeError):
            raise SchemaError("Elastic response needs hits.hits")
        if not isinstance(hits, list):
            raise SchemaError("hits.hits must be an array")
        nxt = json.dumps(hits[-1]["sort"]) if hits and isinstance(hits[-1], dict) and hits[-1].get("sort") else None  # an empty page ends the stream
        return Page(hits, nxt)

    def encode_fixture_page(self, events, next_cursor):  # the next cursor is derived from the last hit's sort values
        return Response(200, {"content-type": "application/json"}, json.dumps({"took": 1, "timed_out": False, "hits": {"hits": events}}).encode())

    def normalize(self, raw):
        eid = need(raw, "_id")
        src = need(raw, "_source", what="_source")
        when = ts(flat_get(src, "@timestamp"), "@timestamp")
        host, user = flat_get(src, "host.name"), flat_get(src, "user.name")
        if not (host or user):
            raise SchemaError("missing host.name or user.name")
        rule = flat_get(src, "kibana.alert.rule.name")
        if not rule:
            raise SchemaError("missing kibana.alert.rule.name")
        threat = (flat_get(src, "kibana.alert.rule.threat") or [{}])[0] or {}
        tech = next((t.get("id") for t in threat.get("technique") or [] if _technique(t.get("id"))), None)
        return NormalizedEvent(eid, f"elastic:{rule}", f"host:{host}" if host else f"user:{user}", when, flat_get(src, "kibana.alert.reason") or rule, alert=True,
                               severity_hint=str(flat_get(src, "kibana.alert.severity") or "").lower() or None, mitre_technique=tech,
                               attack_phase=TACTICS.get(re.sub(r"[^a-z]", "", str((threat.get("tactic") or {}).get("name", "")).lower())),
                               fields={"source_ip": flat_get(src, "source.ip"), "rule": rule})


for _a in (OktaSystemLog, AwsCloudTrail, DefenderEndpoint, ElasticSecurity):
    _a.alerts = getattr(_a, "alerts", False)  # type: ignore[attr-defined]

ADAPTERS: dict[str, Adapter] = {a.name: a for a in (OktaSystemLog(), AwsCloudTrail(), DefenderEndpoint(), ElasticSecurity())}
