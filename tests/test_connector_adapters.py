import json

import pytest

from app.connectors.adapters import ADAPTERS
from app.connectors.base import ConnectorError, ErrorKind, SchemaError
from app.connectors.contract import load_fixture, run_contract_checks
from tests.connector_helpers import resp


@pytest.mark.parametrize("name", sorted(ADAPTERS))
def test_every_adapter_passes_the_contract_checks(name):
    checks = run_contract_checks(ADAPTERS[name])
    assert len(checks) >= 10 and all(c["passed"] for c in checks), [c for c in checks if not c["passed"]]


@pytest.mark.parametrize("name", sorted(ADAPTERS))
def test_fixtures_are_labelled_synthetic_and_adapters_state_their_limits(name):
    a = ADAPTERS[name]
    assert load_fixture(a)["label"].startswith("SYNTHETIC")
    assert a.schema_note and a.source_system and a.kind in ("siem", "edr", "cloud", "identity")


def events(name):
    a = ADAPTERS[name]
    out = []
    for p in load_fixture(a)["pages"]:
        for e in p["events"]:
            try:
                out.append((e, a.normalize(e)))
            except SchemaError:
                pass
    return out


def test_okta_normalization_and_pagination():
    a = ADAPTERS["okta_system_log"]
    by = {n.source_event_id: n for _, n in events("okta_system_log")}
    n = by["a1000000-0000-4000-8000-000000000002"]
    assert n.affected_entity == "user:jdoe@acme.test" and n.event_type == "user.authentication.auth_via_mfa" and n.severity_hint == "warn"
    assert n.fields["outcome"] == "FAILURE" and n.fields["reason"] == "INVALID_CREDENTIALS" and n.fields["ip"] == "203.0.113.5" and not n.alert
    page = a.parse_response(a.encode_fixture_page([{"uuid": "x"}], "abc"))
    assert page.next_cursor == "abc" and page.events == [{"uuid": "x"}]
    assert a.parse_response(a.encode_fixture_page([{"uuid": "x"}], None)).next_cursor is None
    assert a.parse_response(resp(200, {"link": '<https://x/api/v1/logs?after=9>; rel="next"'}, b"[]")).next_cursor is None  # an empty page ends the stream


def test_okta_live_request_shape():
    a = ADAPTERS["okta_system_log"]
    r = a.build_request({"base_url": "https://acme.okta.com/", "page_size": 5000}, None, "2026-11-01T00:00:00+00:00")
    assert r.url == "https://acme.okta.com/api/v1/logs" and r.params == {"limit": 1000, "sortOrder": "ASCENDING", "since": "2026-11-01T00:00:00+00:00"}
    r2 = a.build_request({"base_url": "https://acme.okta.com"}, "tok", "2026-11-01T00:00:00+00:00")
    assert r2.params["after"] == "tok" and "since" not in r2.params and r2.cursor == "tok"  # a cursor wins over the watermark
    assert not any("token" in k.lower() for k in r.params) and "Authorization" not in r.headers


def test_cloudtrail_normalization_and_curated_mitre_mapping():
    by = {n.event_type: n for _, n in events("aws_cloudtrail")}
    assert by["iam.amazonaws.com:CreateAccessKey"].mitre_technique == "T1098.001" and by["iam.amazonaws.com:CreateAccessKey"].attack_phase == "persistence"
    stop = by["cloudtrail.amazonaws.com:StopLogging"]
    assert stop.mitre_technique == "T1562.008" and stop.attack_phase == "defense_evasion" and stop.affected_entity == "user:jdoe"
    assert by["signin.amazonaws.com:ConsoleLogin"].mitre_technique is None  # no mapping is invented
    assert by["sts.amazonaws.com:GetCallerIdentity"].affected_entity.startswith("principal:arn:aws:sts::")


def test_defender_alerts_carry_techniques_and_phases():
    by = {n.source_event_id: n for _, n in events("defender_endpoint_alerts")}
    a = by["da637000000000000001_1"]
    assert a.alert and a.mitre_technique == "T1003" and a.attack_phase == "credential_access" and a.affected_entity == "host:ws-17.acme.test" and a.severity_hint == "high"
    assert by["da637000000000000001_3"].mitre_technique is None  # empty technique list stays empty
    assert by["da637000000000000001_2"].attack_phase == "persistence"


def test_elastic_alerts_flat_and_nested_fields_and_entity_choice():
    by = {n.source_event_id: n for _, n in events("elastic_security_alerts")}
    assert by["e3000001"].affected_entity == "user:jdoe" and by["e3000001"].mitre_technique == "T1110" and by["e3000001"].attack_phase == "credential_access"
    assert by["e3000002"].affected_entity == "host:ws-17" and by["e3000003"].mitre_technique is None and by["e3000003"].attack_phase == "command_and_control"
    a = ADAPTERS["elastic_security_alerts"]
    nested = {"_id": "n1", "_source": {"@timestamp": "2026-11-01T12:00:00Z", "kibana": {"alert": {"rule": {"name": "Nested Rule"}}}, "host": {"name": "h1"}}}
    assert a.normalize(nested).event_type == "elastic:Nested Rule"


@pytest.mark.parametrize("name,bad", [
    ("okta_system_log", {"uuid": "u", "published": "2026-11-01T12:00:00", "eventType": "x", "actor": {"alternateId": "a"}}),  # no timezone
    ("okta_system_log", {"uuid": "u", "published": "not a time", "eventType": "x", "actor": {"alternateId": "a"}}),
    ("okta_system_log", {"uuid": "u", "published": "2026-11-01T12:00:00Z", "eventType": "x", "actor": {}}),
    ("aws_cloudtrail", {"eventID": "e", "eventTime": "2026-11-01T12:00:00Z", "eventName": "X", "userIdentity": {"type": "Root"}}),
    ("defender_endpoint_alerts", {"id": "1", "alertCreationTime": "2026-11-01T12:00:00Z", "title": "t"}),
    ("elastic_security_alerts", {"_id": "1", "_source": {"@timestamp": "2026-11-01T12:00:00Z", "host": {"name": "h"}}}),
    ("elastic_security_alerts", {"_source": {}}),
])
def test_malformed_events_raise_schema_error_only(name, bad):
    with pytest.raises(SchemaError):
        ADAPTERS[name].normalize(bad)


@pytest.mark.parametrize("name,body", [("okta_system_log", b'{"not": "a list"}'), ("aws_cloudtrail", b'{"Events": "x"}'), ("defender_endpoint_alerts", b"{}"),
                                       ("elastic_security_alerts", b'{"hits": {}}'), ("okta_system_log", b"<html>gateway</html>")])
def test_malformed_pages_raise_schema_error(name, body):
    with pytest.raises(SchemaError):
        ADAPTERS[name].parse_response(resp(200, {}, body))


def test_unparseable_cloudtrail_envelope_becomes_a_malformed_event_not_a_crash():
    a = ADAPTERS["aws_cloudtrail"]
    page = a.parse_response(resp(200, {}, json.dumps({"Events": [{"EventId": "e1", "CloudTrailEvent": "{not json"}]}).encode()))
    with pytest.raises(SchemaError):
        a.normalize(page.events[0])


@pytest.mark.parametrize("name", ["aws_cloudtrail", "defender_endpoint_alerts", "elastic_security_alerts"])
def test_adapters_without_a_live_path_refuse_explicitly(name):
    a = ADAPTERS[name]
    assert not a.live_supported
    with pytest.raises(ConnectorError) as e:
        a.build_request({"base_url": "https://x.example"}, None, None)
    assert e.value.kind == ErrorKind.CONFIG and "not implemented" in str(e.value)
