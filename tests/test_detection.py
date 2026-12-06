import pytest

from app import services as svc
from app.detection import service as ds
from app.domain import audit
from app.models import AuditRecord, RuleVersion
from tests.agent_helpers import scenario
from tests.conftest import TS

SIGMA = """
title: Admin sign-in from new network
level: high
tags: [attack.t1078]
detection:
  selection:
    event.type: signin
    user.role|contains: admin
  filter_corp:
    src_ip|startswith: '10.'
  condition: selection and not filter_corp
"""
POS = {"event.type": "signin", "user.role": "global-admin", "src_ip": "203.0.113.5"}
NEG = {"event.type": "signin", "user.role": "global-admin", "src_ip": "10.0.0.7"}


def mk(s, w, name="admin-signin", content=SIGMA, domain="identity", meta=None, by="analyst", **kw):
    meta = {"telemetry_sources": ["okta"], **(meta or {})}
    return ds.create_rule(s, w[by], name, kw.get("fmt", "sigma"), domain, content, meta)


def validated(s, w, **kw):
    rule, v = mk(s, w, **kw)
    an = w["analyst"]
    ds.add_test(s, an, rule.id, "outside corp network", "positive", POS)
    ds.add_test(s, an, rule.id, "corp network is filtered", "negative", NEG)
    ds.run_tests(s, an, rule.id)
    return rule, v


def status(s, rule):
    return ds.validation_status(s, rule, ds.latest(s, rule))["status"]


def test_create_rule_validation_and_permissions(session, world):
    an = world["analyst"]
    for bad in (dict(name="ab"), dict(fmt="regex"), dict(domain="mainframe"), dict(content="title: t")):
        with pytest.raises(svc.Invalid):
            args = dict(name="rule-one", fmt="sigma", domain="identity", content=SIGMA)
            args.update(bad)
            ds.create_rule(session, an, args["name"], args["fmt"], args["domain"], args["content"], {})
    with pytest.raises(svc.Invalid, match="invalid Sigma rule"):
        mk(session, world, name="bad-yaml", content="not: [valid")
    with pytest.raises(svc.Invalid):
        mk(session, world, name="bad-mitre", meta={"mitre": ["1078"]})
    with pytest.raises(svc.Invalid):
        ds.create_rule(session, an, "owned", "sigma", "identity", SIGMA, {}, owner_id=world["agent"].id)
    with pytest.raises(svc.Forbidden):
        mk(session, world, name="viewer-rule", by="viewer")
    rule, v = mk(session, world)
    assert v.version == 1 and v.meta["mitre"] == ["T1078"] and v.meta["title"] == "Admin sign-in from new network" and v.engine_support == "supported"
    with pytest.raises(svc.Conflict):
        mk(session, world)  # duplicate name
    agent_rule, _ = mk(session, world, name="agent-draft", by="agent")  # agents may author drafts
    assert agent_rule.created_by == world["agent"].id


def test_parsing_is_not_validation(session, world):
    rule, _ = mk(session, world)
    an = world["analyst"]
    assert status(session, rule) == "incomplete"
    ds.add_test(session, an, rule.id, "pos", "positive", POS)
    assert status(session, rule) == "incomplete"  # no negative yet
    ds.add_test(session, an, rule.id, "neg", "negative", NEG)
    assert status(session, rule) == "unvalidated"  # tests exist but never ran
    run = ds.run_tests(session, an, rule.id)
    assert run.passed and status(session, rule) == "validated"
    ds.add_test(session, an, rule.id, "another negative", "negative", {"event.type": "logout"})
    assert status(session, rule) == "stale"  # a new test has not been run
    ds.run_tests(session, an, rule.id)
    assert status(session, rule) == "validated"


def test_failing_test_means_failed_not_validated(session, world):
    rule, _ = mk(session, world)
    an = world["analyst"]
    ds.add_test(session, an, rule.id, "pos", "positive", POS)
    ds.add_test(session, an, rule.id, "claims to be negative but matches", "negative", {**POS, "src_ip": "198.51.100.1"})
    run = ds.run_tests(session, an, rule.id)
    assert not run.passed and [r["passed"] for r in run.results] == [True, False]
    assert status(session, rule) == "failed"
    assert run.results[1]["expected_match"] is False and run.results[1]["actual_match"] is True


def test_run_needs_tests_and_permission(session, world):
    rule, _ = mk(session, world)
    with pytest.raises(svc.Conflict, match="add at least one test"):
        ds.run_tests(session, world["analyst"], rule.id)
    ds.add_test(session, world["analyst"], rule.id, "p", "positive", POS)
    with pytest.raises(svc.Forbidden):
        ds.run_tests(session, world["viewer"], rule.id)
    assert ds.run_tests(session, world["agent"], rule.id).ran_by == world["agent"].id  # evaluation is read-only
    for bad in (dict(name="", kind="positive", event=POS), dict(name="x", kind="maybe", event=POS), dict(name="x", kind="positive", event={}),
                dict(name="x", kind="positive", event={"a": "y" * 30000})):
        with pytest.raises(svc.Invalid):
            ds.add_test(session, world["analyst"], rule.id, **bad)


def test_versions_are_immutable_and_invalidate_validation(session, world):
    rule, v1 = validated(session, world)
    an = world["analyst"]
    assert status(session, rule) == "validated"
    with pytest.raises(svc.Conflict, match="unchanged"):
        ds.add_version(session, an, rule.id, SIGMA)
    v2 = ds.add_version(session, an, rule.id, SIGMA.replace("signin", "login"), change_note="rename event type")
    assert v2.version == 2 and v2.content_sha256 != v1.content_sha256 and v2.change_note == "rename event type"
    assert status(session, rule) == "unvalidated"  # validation never carries over to a new version
    run = ds.run_tests(session, an, rule.id)
    assert not run.passed and [r["name"] for r in run.regressions] == ["outside corp network"] and run.regressions[0]["previous_version"] == 1
    assert status(session, rule) == "failed"
    old = ds.run_tests(session, an, rule.id, version=1)  # v1 itself is still intact and still passes
    assert old.passed
    v1.content = "tampered"
    with pytest.raises(PermissionError):
        session.commit()
    session.rollback()
    with pytest.raises(svc.NotFound):
        ds.run_tests(session, an, rule.id, version=9)


def test_metadata_change_alone_is_a_new_version(session, world):
    rule, _ = mk(session, world)
    v2 = ds.add_version(session, world["analyst"], rule.id, SIGMA, {"telemetry_sources": ["okta", "azure-ad"], "mitre": ["T1110"]})
    assert v2.meta["mitre"] == ["T1078", "T1110"] and v2.meta["telemetry_sources"] == ["azure-ad", "okta"]


def test_other_formats_and_unsupported_sigma_can_never_be_validated(session, world):
    an = world["analyst"]
    yara, yv = ds.create_rule(session, an, "yara-rule", "yara", "endpoint", "rule x { condition: true }", {"mitre": ["T1059"], "telemetry_sources": ["edr"]})
    kql, _ = ds.create_rule(session, an, "kql-rule", "siem_query", "identity", "SigninLogs | where RiskLevel == 'high'", {"query_language": "kql"})
    unsup, uv = ds.create_rule(session, an, "regex-rule", "sigma", "endpoint", "title: t\ndetection:\n  s:\n    a|re: '.*x'\n  condition: s\n", {"telemetry_sources": ["edr"]})
    for r in (yara, kql, unsup):
        ds.add_test(session, an, r.id, "p", "positive", {"a": "x"})
        ds.add_test(session, an, r.id, "n", "negative", {"a": "y"})
        assert status(session, r) == "untestable"
        with pytest.raises(svc.Conflict, match="cannot be validated here"):
            ds.run_tests(session, an, r.id)
    assert yv.engine_support == "no_local_engine" and uv.engine_support == "unsupported"
    assert ds.suggest_tests(session, an, yara.id)["positive"] == []
    cov = ds.coverage(session, an)
    ep = next(m for m in cov["matrix"] if m["domain"] == "endpoint")
    assert ep["rules"] == 2 and ep["validated"] == 0 and ep["untestable"] == 2 and ep["effective_techniques"] == []
    with pytest.raises(svc.Invalid):
        ds.create_rule(session, an, "empty-yara", "yara", "endpoint", "  ", {})


def test_suggested_tests_are_verified_and_can_validate_a_rule(session, world):
    rule, _ = mk(session, world)
    an = world["analyst"]
    sug = ds.suggest_tests(session, an, rule.id)
    assert sug["positive"] and sug["negative"]
    for e in sug["positive"]:
        ds.add_test(session, an, rule.id, "generated positive", "positive", e)
    for e in sug["negative"][:2]:
        ds.add_test(session, an, rule.id, "generated negative", "negative", e)
    assert ds.run_tests(session, an, rule.id).passed and status(session, rule) == "validated"


def test_feedback_stats_need_enough_data(session, world):
    rule, _ = mk(session, world)
    an = world["analyst"]
    for i in range(4):
        ds.record_feedback(session, an, rule.id, "false_positive", f"a{i}", "scanner")
    s = ds.feedback_stats(session, rule)
    assert s["insufficient_data"] and s["false_positive_rate"] is None and s["precision"] is None and "no rate is claimed" in s["note"]
    for i in range(4, 6):
        ds.record_feedback(session, an, rule.id, "false_positive", f"a{i}", "scanner")
    for i in range(6):
        ds.record_feedback(session, an, rule.id, "true_positive", f"t{i}")
    ds.record_feedback(session, an, rule.id, "undetermined", "u1")
    s = ds.feedback_stats(session, rule)
    assert s["decided"] == 12 and s["false_positive_rate"] == 0.5 and s["precision"] == 0.5 and not s["insufficient_data"]
    assert s["counts"]["undetermined"] == 1 and sum(s["false_positives_by_week"].values()) == 6
    with pytest.raises(svc.Invalid):
        ds.record_feedback(session, an, rule.id, "false_positive", "x", "")  # needs a reason
    with pytest.raises(svc.Invalid):
        ds.record_feedback(session, an, rule.id, "great", "x")
    for who in ("viewer", "agent"):
        with pytest.raises(svc.Forbidden):
            ds.record_feedback(session, world[who], rule.id, "true_positive", "x")
    inc, _ = scenario(session, world)
    ds.record_feedback(session, an, rule.id, "true_positive", "linked", incident_id=inc.id)
    with pytest.raises(svc.NotFound):
        ds.record_feedback(session, world["other_admin"], rule.id, "true_positive", "x")


def test_telemetry_registry(session, world):
    inc, ids = scenario(session, world)
    an = world["analyst"]
    t = ds.upsert_telemetry(session, an, "okta", "identity", "active", "prod tenant")
    ds.upsert_telemetry(session, an, "cloudtrail", "cloud", "degraded")
    assert ds.upsert_telemetry(session, an, "okta", "identity", "degraded").id == t.id  # update in place
    rows = {r["name"]: r for r in ds.list_telemetry(session, an)}
    assert rows["okta"]["status"] == "degraded" and rows["okta"]["observed_incident_events"] == 1 and rows["okta"]["last_observed_event"]
    assert rows["cloudtrail"]["observed_incident_events"] == 1
    for bad in (("", "identity", "active"), ("x", "mainframe", "active"), ("x", "identity", "healthy")):
        with pytest.raises(svc.Invalid):
            ds.upsert_telemetry(session, an, *bad)
    for who in ("viewer", "agent"):
        with pytest.raises(svc.Forbidden):
            ds.upsert_telemetry(session, world[who], "x", "identity", "active")
    assert ds.list_telemetry(session, world["other_admin"]) == []
    assert session.query(AuditRecord).filter_by(action="telemetry.upserted").count() == 3


def test_coverage_needs_validated_rule_and_active_telemetry(session, world):
    an, cmd = world["analyst"], world["incident_commander"]
    rule, _ = validated(session, world)
    ds.add_target(session, cmd, "identity", "T1078", 1, "crown jewels")
    cov = ds.coverage(session, an)
    gap = next(g for g in cov["gaps"] if g["technique"] == "T1078")
    assert "okta (not registered)" in gap["reasons"][0]
    ds.upsert_telemetry(session, an, "okta", "identity", "degraded")
    assert "okta (degraded)" in ds.coverage(session, an)["gaps"][0]["reasons"][0]
    ds.upsert_telemetry(session, an, "okta", "identity", "active")
    cov = ds.coverage(session, an)
    ident = next(m for m in cov["matrix"] if m["domain"] == "identity")
    assert cov["gaps"] == [] and ident["effective_techniques"] == ["T1078"] and ident["validated"] == 1 and ident["telemetry"]["active"] == 1
    ds.add_version(session, an, rule.id, SIGMA.replace("signin", "login"))  # new version is unvalidated again
    assert ds.coverage(session, an)["gaps"][0]["reasons"][0].startswith("admin-signin: unvalidated")
    ds.add_target(session, cmd, "identity", "T1110", 2)
    assert any(g["technique"] == "T1110" and g["reasons"] == ["no rule maps this technique"] for g in ds.coverage(session, an)["gaps"])
    with pytest.raises(svc.Conflict):
        ds.add_target(session, cmd, "identity", "T1110")
    with pytest.raises(svc.Forbidden):
        ds.add_target(session, an, "identity", "T1111")
    with pytest.raises(svc.Invalid):
        ds.add_target(session, cmd, "identity", "bogus")


def test_declared_coverage_without_telemetry_sources_is_not_effective(session, world):
    an = world["analyst"]
    rule, _ = ds.create_rule(session, an, "no-telemetry-declared", "sigma", "identity", SIGMA, {})
    ds.add_test(session, an, rule.id, "p", "positive", POS)
    ds.add_test(session, an, rule.id, "n", "negative", NEG)
    ds.run_tests(session, an, rule.id)
    ds.add_target(session, world["incident_commander"], "identity", "T1078")
    gap = ds.coverage(session, an)["gaps"][0]
    assert "declares no telemetry sources" in gap["reasons"][0]


def test_observed_techniques_from_incidents_become_gaps(session, world):
    inc, ids = scenario(session, world)
    an = world["analyst"]
    ds.upsert_telemetry(session, an, "cloudtrail", "cloud", "active")
    for src, eid, tech in (("cloudtrail", "t1", "T1098.001"), ("mystery-feed", "t2", "T1190")):
        svc.add_evidence(session, an, inc.id, source_system=src, source_event_id=eid, event_type="x", affected_entity="e", event_ts=TS,
                         raw={"k": eid}, raw_ref="r", normalized={"mitre_technique": tech}, synthetic=True)
    gaps = {(g["domain"], g["technique"]): g for g in ds.coverage(session, an)["gaps"]}
    g1, g2 = gaps[("cloud", "T1098.001")], gaps[("unmapped", "T1190")]
    assert g1["origin"] == "observed" and g1["incidents"] == [str(inc.id)] and g1["priority"] == 1  # SEV-1 incident
    assert g2["reasons"] == ["no rule maps this technique"]


def test_missed_detection_analysis(session, world):
    inc, ids = scenario(session, world)
    an = world["analyst"]
    rule, _ = validated(session, world)
    mk(session, world, name="unvalidated-one", meta={"mitre": ["T1110"]})
    rec = lambda **k: ds.record_missed_detection(session, an, inc.id, k.pop("d", "attacker did X"), **k)  # noqa: E731
    rec(telemetry_available=False, technique="T1059", domain="endpoint")
    rec(telemetry_available=True, technique="T1059")
    rec(telemetry_available=True, technique="T1078", domain="identity")
    rec(telemetry_available=True, technique="T1110")
    rec(telemetry_available=True)
    by = [m["causes"] for m in ds.list_missed_detections(session, an)]
    assert by == [["telemetry_missing", "no_rule_for_technique"], ["no_rule_for_technique"], ["validated_rule_exists_but_did_not_alert"],
                  ["rule_exists_but_not_validated"], ["no_technique_recorded"]]
    with pytest.raises(svc.Invalid):
        rec(telemetry_available=True, technique="nope")
    with pytest.raises(svc.Invalid):
        rec(telemetry_available=True, evidence_ids=[__import__("uuid").uuid4()])
    with pytest.raises(svc.Invalid):
        ds.record_missed_detection(session, an, inc.id, " ", True)
    with pytest.raises(svc.Forbidden):
        ds.record_missed_detection(session, world["viewer"], inc.id, "x", True)
    with pytest.raises(svc.NotFound):
        ds.record_missed_detection(session, world["other_admin"], inc.id, "x", True)


def test_recommendations_are_derived_from_recorded_facts(session, world):
    inc, _ = scenario(session, world)
    an, cmd = world["analyst"], world["incident_commander"]
    rule, _ = validated(session, world)
    ds.upsert_telemetry(session, an, "okta", "identity", "active")
    noisy, _ = mk(session, world, name="noisy-rule", meta={"mitre": ["T1110"]})
    for i in range(8):
        ds.record_feedback(session, an, noisy.id, "false_positive", f"f{i}", "scanner")
    for i in range(4):
        ds.record_feedback(session, an, noisy.id, "true_positive", f"t{i}")
    ds.add_target(session, cmd, "network", "T1071", 2, "C2 over web")
    ds.record_missed_detection(session, an, inc.id, "lateral movement not alerted", True, "T1021")
    recs = ds.recommendations(session, an)
    kinds = {r["type"] for r in recs}
    assert kinds == {"close_coverage_gap", "add_tests", "tune_rule", "address_missed_detection"}
    tune = next(r for r in recs if r["type"] == "tune_rule")
    assert "67%" in tune["reason"] and "12 decided" in tune["reason"]
    assert [r["priority_hint"] for r in recs] == sorted(r["priority_hint"] for r in recs)
    assert not any(r["refs"].get("rule_ids") == [str(rule.id)] and r["type"] == "tune_rule" for r in recs)


def test_retire_inventory_isolation_and_audit(session, world):
    rule, _ = validated(session, world)
    cmd, an = world["incident_commander"], world["analyst"]
    with pytest.raises(svc.Forbidden):
        ds.retire_rule(session, an, rule.id, "obsolete")
    with pytest.raises(svc.Invalid):
        ds.retire_rule(session, cmd, rule.id, " ")
    inv = ds.inventory(session, an)
    assert len(inv) == 1 and inv[0]["validation"]["status"] == "validated" and inv[0]["tests"] == {"positive": 1, "negative": 1}
    ds.retire_rule(session, cmd, rule.id, "replaced by new rule")
    assert ds.inventory(session, an) == []  # retired rules leave the inventory and coverage
    with pytest.raises(svc.Conflict):
        ds.add_version(session, an, rule.id, SIGMA.replace("signin", "login"))
    with pytest.raises(svc.Conflict):
        ds.retire_rule(session, cmd, rule.id, "again")
    o = world["other_admin"]
    for call in (lambda: ds.get_rule(session, o, rule.id), lambda: ds.run_tests(session, o, rule.id), lambda: ds.rule_detail(session, o, rule.id),
                 lambda: ds.add_test(session, o, rule.id, "x", "positive", POS)):
        with pytest.raises(svc.NotFound):
            call()
    assert ds.inventory(session, o) == [] and ds.coverage(session, o)["gaps"] == []
    assert audit.verify_chain(session, world["org"].id)["ok"]
    assert session.query(RuleVersion).count() == 1


def test_rule_detail_shows_versions_tests_and_runs(session, world):
    rule, _ = validated(session, world)
    ds.add_version(session, world["analyst"], rule.id, SIGMA.replace("high", "medium").replace("level: medium", "level: medium"), {"telemetry_sources": ["okta"], "level": "medium"})
    d = ds.rule_detail(session, world["viewer"], rule.id)
    assert [v["version"] for v in d["versions"]] == [1, 2] and len(d["tests"]) == 2 and d["runs"][0]["version"] == 1
    assert d["validation"]["status"] == "unvalidated" and d["last_run"]["version"] == 1
