"""Detection engineering service. A rule is `validated` only when its latest version has executed, passing synthetic
tests (>=1 positive and >=1 negative) covering every current test. Parsing alone never validates anything."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.coordination import _human_owner
from app.detection import sigma as sg
from app.domain import audit
from app.models import (
    AlertFeedback, CoverageTarget, DetectionRule, DetectionTest, Evidence, Incident, MissedDetection, RootCauseAnalysis,
    RuleVersion, TelemetrySource, TestRun, User, aware, now,
)
from app.services import Conflict, Invalid, NotFound, _require, get_incident

DOMAINS = ("identity", "endpoint", "cloud", "network", "kubernetes", "data_protection", "application_security", "cicd")
FORMATS = ("sigma", "yara", "siem_query", "cloud_native")
TELEMETRY_STATUS = ("active", "degraded", "absent")
DISPOSITIONS = ("true_positive", "benign_true_positive", "false_positive", "undetermined")
MIN_DECIDED = 10  # below this many decided alerts, no rate or quality claim is made
FP_TUNE_THRESHOLD = 0.4
MAX_EVENT_BYTES = 20_000


def _audit(session: Session, actor: User, event: str, etype: str, eid, payload: dict | None = None):
    audit.record(session, actor.org_id, actor.id, event, etype, eid, payload or {})


# ------------------------------------------------------------------ telemetry sources
def upsert_telemetry(session: Session, actor: User, name: str, domain: str, status: str, notes: str = "") -> TelemetrySource:
    _require(session, actor, "detection.telemetry")
    if domain not in DOMAINS or status not in TELEMETRY_STATUS or not name.strip():
        raise Invalid(f"name is required, domain in {DOMAINS}, status in {TELEMETRY_STATUS}")
    t = session.scalars(select(TelemetrySource).where(TelemetrySource.org_id == actor.org_id, TelemetrySource.name == name.strip())).first()
    prev = t.status if t else None
    if t:
        t.domain, t.status, t.notes, t.updated_by = domain, status, notes, actor.id
    else:
        t = TelemetrySource(org_id=actor.org_id, name=name.strip(), domain=domain, status=status, notes=notes, updated_by=actor.id)
        session.add(t)
    session.flush()
    _audit(session, actor, "telemetry.upserted", "telemetry", t.id, {"name": t.name, "domain": domain, "status": status, "previous": prev})
    session.commit()
    return t


def list_telemetry(session: Session, actor: User) -> list[dict]:
    _require(session, actor, "detection.read")
    seen: dict[str, tuple[int, dt.datetime]] = {}
    for src, ts in session.execute(select(Evidence.source_system, Evidence.event_ts).where(Evidence.org_id == actor.org_id)):
        n, last = seen.get(src.lower(), (0, aware(ts)))
        seen[src.lower()] = (n + 1, max(last, aware(ts)))
    out = []
    for t in session.scalars(select(TelemetrySource).where(TelemetrySource.org_id == actor.org_id).order_by(TelemetrySource.domain, TelemetrySource.name)):
        n, last = seen.get(t.name.lower(), (0, None))
        out.append({"id": str(t.id), "name": t.name, "domain": t.domain, "status": t.status, "notes": t.notes,
                    "observed_incident_events": n, "last_observed_event": last.isoformat() if last else None})
    return out


# ------------------------------------------------------------------ rules and versions
def _metadata(fmt: str, content: str, meta: dict | None) -> tuple[dict, str, list[str]]:
    meta = dict(meta or {})
    mitre = {str(t).upper() for t in meta.get("mitre", [])}
    if any(not sg.TECHNIQUE.match(t) for t in mitre):
        raise Invalid("mitre techniques must look like T1078 or T1078.004")
    sources = [str(s).strip() for s in meta.get("telemetry_sources", []) if str(s).strip()]
    title, level, support, reasons = meta.get("title"), meta.get("level"), "no_local_engine", ["no local test engine for this format"]
    if fmt == "sigma":
        try:
            c = sg.compile_sigma(content)
        except sg.RuleError as e:
            raise Invalid(f"invalid Sigma rule: {e}")
        mitre |= set(c.mitre)
        title, level = title or c.title, level or c.level
        support, reasons = c.support, c.reasons
    elif not content.strip():
        raise Invalid("rule content is required")
    out = {"title": title or "untitled", "level": level, "description": meta.get("description", ""),
           "mitre": sorted(mitre), "telemetry_sources": sorted(set(sources))}
    if fmt == "siem_query":
        out["query_language"] = meta.get("query_language", "other")
    return out, support, reasons


def _hash(content: str, meta: dict) -> str:
    return hashlib.sha256((content + json.dumps(meta, sort_keys=True)).encode()).hexdigest()


def get_rule(session: Session, actor: User, rule_id: uuid.UUID) -> DetectionRule:
    r = session.scalars(select(DetectionRule).where(DetectionRule.id == rule_id, DetectionRule.org_id == actor.org_id)).first()
    if not r:
        raise NotFound("detection rule not found")
    return r


def versions(session: Session, rule: DetectionRule) -> list[RuleVersion]:
    return list(session.scalars(select(RuleVersion).where(RuleVersion.rule_id == rule.id).order_by(RuleVersion.version)))


def latest(session: Session, rule: DetectionRule) -> RuleVersion:
    return session.scalars(select(RuleVersion).where(RuleVersion.rule_id == rule.id).order_by(RuleVersion.version.desc()).limit(1)).one()


def create_rule(session: Session, actor: User, name: str, fmt: str, domain: str, content: str, metadata: dict | None = None,
                owner_id: uuid.UUID | None = None) -> tuple[DetectionRule, RuleVersion]:
    _require(session, actor, "detection.write")
    if fmt not in FORMATS or domain not in DOMAINS:
        raise Invalid(f"format must be in {FORMATS} and domain in {DOMAINS}")
    if not (3 <= len(name.strip()) <= 120):
        raise Invalid("rule name must be 3-120 characters")
    if session.scalars(select(DetectionRule.id).where(DetectionRule.org_id == actor.org_id, DetectionRule.name == name.strip())).first():
        raise Conflict("a rule with that name already exists")
    if owner_id:
        _human_owner(session, actor, owner_id)
    meta, support, reasons = _metadata(fmt, content, metadata)
    rule = DetectionRule(org_id=actor.org_id, name=name.strip(), format=fmt, domain=domain, owner_id=owner_id, created_by=actor.id)
    session.add(rule)
    session.flush()
    v = RuleVersion(org_id=actor.org_id, rule_id=rule.id, version=1, content=content, content_sha256=_hash(content, meta), meta=meta,
                    engine_support=support, engine_reasons=reasons, created_by=actor.id)
    session.add(v)
    session.flush()
    _audit(session, actor, "detection.rule_created", "rule", rule.id, {"name": rule.name, "format": fmt, "domain": domain, "sha256": v.content_sha256})
    session.commit()
    return rule, v


def add_version(session: Session, actor: User, rule_id: uuid.UUID, content: str, metadata: dict | None = None, change_note: str = "") -> RuleVersion:
    rule = get_rule(session, actor, rule_id)
    _require(session, actor, "detection.write", "rule", rule.id)
    if rule.status == "retired":
        raise Conflict("rule is retired")
    cur = latest(session, rule)
    meta, support, reasons = _metadata(rule.format, content, metadata if metadata is not None else cur.meta)
    h = _hash(content, meta)
    if h == cur.content_sha256:
        raise Conflict("content and metadata are unchanged; nothing to version")
    v = RuleVersion(org_id=actor.org_id, rule_id=rule.id, version=cur.version  1, content=content, content_sha256=h, meta=meta,
                    engine_support=support, engine_reasons=reasons, change_note=change_note, created_by=actor.id)
    session.add(v)
    session.flush()
    _audit(session, actor, "detection.rule_versioned", "rule", rule.id, {"version": v.version, "sha256": h, "note": change_note})
    session.commit()
    return v


def retire_rule(session: Session, actor: User, rule_id: uuid.UUID, reason: str) -> DetectionRule:
    rule = get_rule(session, actor, rule_id)
    _require(session, actor, "detection.manage", "rule", rule.id)
    if not reason.strip():
        raise Invalid("retiring a rule requires a reason")
    if rule.status == "retired":
        raise Conflict("rule is already retired")
    rule.status, rule.retired_reason = "retired", reason
    _audit(session, actor, "detection.rule_retired", "rule", rule.id, {"reason": reason})
    session.commit()
    return rule


# ------------------------------------------------------------------ tests and runs
def _tests(session: Session, rule: DetectionRule) -> list[DetectionTest]:
    return list(session.scalars(select(DetectionTest).where(DetectionTest.rule_id == rule.id).order_by(DetectionTest.created_at, DetectionTest.id)))


def add_test(session: Session, actor: User, rule_id: uuid.UUID, name: str, kind: str, event: dict) -> DetectionTest:
    rule = get_rule(session, actor, rule_id)
    _require(session, actor, "detection.write", "rule", rule.id)
    if kind not in ("positive", "negative") or not name.strip() or not isinstance(event, dict) or not event:
        raise Invalid("a test needs a name, kind positive|negative, and a non-empty event object")
    if len(json.dumps(event)) > MAX_EVENT_BYTES:
        raise Invalid("test event is too large")
    t = DetectionTest(org_id=actor.org_id, rule_id=rule.id, name=name.strip(), kind=kind, event=event, created_by=actor.id)
    session.add(t)
    session.flush()
    _audit(session, actor, "detection.test_added", "rule", rule.id, {"test": str(t.id), "kind": kind})
    session.commit()
    return t


def suggest_tests(session: Session, actor: User, rule_id: uuid.UUID, version: int | None = None) -> dict:
    """Synthetic event generation. Every suggested event was verified by the evaluator; nothing is persisted."""
    rule = get_rule(session, actor, rule_id)
    _require(session, actor, "detection.write", "rule", rule.id)
    v = _version(session, rule, version)
    if rule.format != "sigma":
        return {"positive": [], "negative": [], "notes": [f"no local engine for {rule.format}; write tests by hand once an engine exists"]}
    return sg.generate_tests(sg.compile_sigma(v.content))


def _version(session: Session, rule: DetectionRule, version: int | None) -> RuleVersion:
    if version is None:
        return latest(session, rule)
    v = session.scalars(select(RuleVersion).where(RuleVersion.rule_id == rule.id, RuleVersion.version == version)).first()
    if not v:
        raise NotFound("rule version not found")
    return v


def run_tests(session: Session, actor: User, rule_id: uuid.UUID, version: int | None = None) -> TestRun:
    rule = get_rule(session, actor, rule_id)
    _require(session, actor, "detection.run_tests", "rule", rule.id)
    v = _version(session, rule, version)
    if rule.format != "sigma" or v.engine_support != "supported":
        raise Conflict("no local test engine can execute this rule: " + "; ".join(v.engine_reasons or ["unsupported format"])  ". It cannot be validated here.")
    tests = _tests(session, rule)
    if not tests:
        raise Conflict("add at least one test first")
    compiled = sg.compile_sigma(v.content)
    results = []
    for t in tests:
        expected = t.kind == "positive"
        try:
            actual, err = sg.evaluate(compiled, t.event), None
        except sg.RuleError as e:
            actual, err = None, str(e)
        results.append({"test_id": str(t.id), "name": t.name, "kind": t.kind, "expected_match": expected, "actual_match": actual,
                        "passed": err is None and actual == expected, "error": err})
    prior = session.scalars(select(TestRun).where(TestRun.rule_id == rule.id, TestRun.version < v.version).order_by(TestRun.version.desc(), TestRun.ran_at.desc()).limit(1)).first()
    regressions = []
    if prior:
        was = {r["test_id"]: r["passed"] for r in prior.results}
        regressions = [{"test_id": r["test_id"], "name": r["name"], "kind": r["kind"], "previous_version": prior.version}
                       for r in results if not r["passed"] and was.get(r["test_id"]) is True]
    run = TestRun(org_id=actor.org_id, rule_id=rule.id, rule_version_id=v.id, version=v.version, passed=all(r["passed"] for r in results),
                  test_ids=[str(t.id) for t in tests], results=results, regressions=regressions, ran_by=actor.id)
    session.add(run)
    session.flush()
    _audit(session, actor, "detection.tests_run", "rule", rule.id, {"version": v.version, "passed": run.passed, "tests": len(tests), "regressions": len(regressions)})
    session.commit()
    return run


def validation_status(session: Session, rule: DetectionRule, v: RuleVersion) -> dict:
    """The only place `validated` is decided."""
    if rule.format != "sigma" or v.engine_support != "supported":
        return {"status": "untestable", "reason": "; ".join(v.engine_reasons) or "no local engine"}
    tests = _tests(session, rule)
    pos, neg = sum(t.kind == "positive" for t in tests), sum(t.kind == "negative" for t in tests)
    if not pos or not neg:
        return {"status": "incomplete", "reason": f"needs at least one positive and one negative test (has {pos} positive, {neg} negative)"}
    run = session.scalars(select(TestRun).where(TestRun.rule_version_id == v.id).order_by(TestRun.ran_at.desc(), TestRun.id).limit(1)).first()
    if not run:
        return {"status": "unvalidated", "reason": "tests have not been run against this version"}
    if set(run.test_ids) != {str(t.id) for t in tests}:
        return {"status": "stale", "reason": "tests were added since the last run; run them again"}
    return {"status": "validated", "reason": f"{len(tests)} synthetic tests passed"} if run.passed else \
        {"status": "failed", "reason": f"{sum(not r['passed'] for r in run.results)} test(s) failed"}


# ------------------------------------------------------------------ feedback (false-positive tracking, alert quality)
def record_feedback(session: Session, actor: User, rule_id: uuid.UUID, disposition: str, alert_ref: str, reason: str = "",
                    incident_id: uuid.UUID | None = None, version: int | None = None) -> AlertFeedback:
    rule = get_rule(session, actor, rule_id)
    _require(session, actor, "detection.feedback", "rule", rule.id)
    if disposition not in DISPOSITIONS or not alert_ref.strip():
        raise Invalid(f"disposition must be in {DISPOSITIONS} and an alert reference is required")
    if disposition == "false_positive" and not reason.strip():
        raise Invalid("a false-positive disposition needs a reason")
    if incident_id:
        get_incident(session, actor, incident_id)
    if version is not None:
        _version(session, rule, version)
    f = AlertFeedback(org_id=actor.org_id, rule_id=rule.id, rule_version=version, disposition=disposition, alert_ref=alert_ref.strip(),
                      incident_id=incident_id, reason=reason, recorded_by=actor.id)
    session.add(f)
    session.flush()
    _audit(session, actor, "detection.feedback", "rule", rule.id, {"disposition": disposition, "alert": alert_ref})
    session.commit()
    return f


def feedback_stats(session: Session, rule: DetectionRule) -> dict:
    rows = list(session.scalars(select(AlertFeedback).where(AlertFeedback.rule_id == rule.id).order_by(AlertFeedback.at)))
    c = {d: sum(r.disposition == d for r in rows) for d in DISPOSITIONS}
    decided = c["true_positive"] + c["benign_true_positive"] + c["false_positive"]
    weeks: dict[str, int] = {}
    for r in rows:
        if r.disposition == "false_positive":
            y, w, _ = aware(r.at).isocalendar()
            weeks[f"{y}-W{w:02d}"] = weeks.get(f"{y}-W{w:02d}", 0) + 1
    enough = decided >= MIN_DECIDED
    return {"counts": c, "decided": decided, "insufficient_data": not enough,
            "false_positive_rate": (c["false_positive"] / decided) if enough else None,
            "precision": (c["true_positive"] / decided) if enough else None,
            "false_positives_by_week": weeks,
            "note": None if enough else f"fewer than {MIN_DECIDED} decided alerts; no rate is claimed"}


# ------------------------------------------------------------------ coverage targets, missed detections
def add_target(session: Session, actor: User, domain: str, technique: str, priority: int = 3, rationale: str = "") -> CoverageTarget:
    _require(session, actor, "detection.manage")
    technique = technique.upper()
    if domain not in DOMAINS or not sg.TECHNIQUE.match(technique) or priority not in (1, 2, 3, 4):
        raise Invalid("domain, a valid technique id and priority 1-4 are required")
    if session.scalars(select(CoverageTarget.id).where(CoverageTarget.org_id == actor.org_id, CoverageTarget.domain == domain, CoverageTarget.technique == technique)).first():
        raise Conflict("target already exists")
    t = CoverageTarget(org_id=actor.org_id, domain=domain, technique=technique, priority=priority, rationale=rationale, created_by=actor.id)
    session.add(t)
    session.flush()
    _audit(session, actor, "detection.target_added", "target", t.id, {"domain": domain, "technique": technique})
    session.commit()
    return t


def list_targets(session: Session, actor: User) -> list[CoverageTarget]:
    _require(session, actor, "detection.read")
    return list(session.scalars(select(CoverageTarget).where(CoverageTarget.org_id == actor.org_id).order_by(CoverageTarget.domain, CoverageTarget.technique)))


def record_missed_detection(session: Session, actor: User, incident_id: uuid.UUID, description: str, telemetry_available: bool,
                            technique: str | None = None, domain: str | None = None, evidence_ids: list[uuid.UUID] | None = None) -> MissedDetection:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "detection.feedback", "incident", inc.id)
    if not description.strip():
        raise Invalid("describe what was not detected")
    technique = technique.upper() if technique else None
    if technique and not sg.TECHNIQUE.match(technique):
        raise Invalid("technique must look like T1078 or T1078.004")
    if domain and domain not in DOMAINS:
        raise Invalid(f"domain must be in {DOMAINS}")
    ids = list(set(evidence_ids or []))
    if ids and len(session.scalars(select(Evidence.id).where(Evidence.id.in_(ids), Evidence.incident_id == inc.id, Evidence.org_id == actor.org_id)).all()) != len(ids):
        raise Invalid("references evidence that does not exist in this incident")
    m = MissedDetection(org_id=actor.org_id, incident_id=inc.id, description=description, technique=technique, domain=domain,
                        telemetry_available=telemetry_available, evidence_ids=[str(i) for i in ids], recorded_by=actor.id)
    session.add(m)
    session.flush()
    _audit(session, actor, "detection.missed_recorded", "incident", inc.id, {"technique": technique, "domain": domain, "telemetry_available": telemetry_available})
    session.commit()
    return m


def _current_rules(session: Session, org) -> list[tuple[DetectionRule, RuleVersion, dict]]:
    out = []
    for r in session.scalars(select(DetectionRule).where(DetectionRule.org_id == org, DetectionRule.status == "active").order_by(DetectionRule.name)):
        v = latest(session, r)
        out.append((r, v, validation_status(session, r, v)))
    return out


def list_missed_detections(session: Session, actor: User) -> list[dict]:
    """False-negative analysis, computed against the current rule set and telemetry registry."""
    _require(session, actor, "detection.read")
    rules = _current_rules(session, actor.org_id)
    out = []
    for m in session.scalars(select(MissedDetection).where(MissedDetection.org_id == actor.org_id).order_by(MissedDetection.at)):
        causes, rule_ids = [], []
        if not m.telemetry_available:
            causes.append("telemetry_missing")
        if m.technique:
            mapped = [(r, st) for r, v, st in rules if m.technique in v.meta["mitre"] and (not m.domain or r.domain == m.domain)]
            rule_ids = [str(r.id) for r, _ in mapped]
            if not mapped:
                causes.append("no_rule_for_technique")
            elif any(st["status"] == "validated" for _, st in mapped):
                causes.append("validated_rule_exists_but_did_not_alert")
            else:
                causes.append("rule_exists_but_not_validated")
        else:
            causes.append("no_technique_recorded")
        out.append({"id": str(m.id), "incident_id": str(m.incident_id), "description": m.description, "technique": m.technique, "domain": m.domain,
                    "telemetry_available": m.telemetry_available, "causes": causes, "rule_ids": rule_ids})
    return out


# ------------------------------------------------------------------ inventory, coverage, recommendations
def rule_view(session: Session, rule: DetectionRule, v: RuleVersion | None = None, status: dict | None = None) -> dict:
    v = v or latest(session, rule)
    tests = _tests(session, rule)
    last = session.scalars(select(TestRun).where(TestRun.rule_id == rule.id).order_by(TestRun.ran_at.desc(), TestRun.id).limit(1)).first()
    return {"id": str(rule.id), "name": rule.name, "format": rule.format, "domain": rule.domain, "status": rule.status,
            "owner_id": str(rule.owner_id) if rule.owner_id else None, "version": v.version, "title": v.meta["title"], "level": v.meta["level"],
            "mitre": v.meta["mitre"], "telemetry_sources": v.meta["telemetry_sources"], "engine_support": v.engine_support,
            "validation": status or validation_status(session, rule, v),
            "tests": {"positive": sum(t.kind == "positive" for t in tests), "negative": sum(t.kind == "negative" for t in tests)},
            "last_run": {"version": last.version, "passed": last.passed, "ran_at": aware(last.ran_at).isoformat(), "regressions": len(last.regressions)} if last else None,
            "feedback": feedback_stats(session, rule)}


def inventory(session: Session, actor: User) -> list[dict]:
    _require(session, actor, "detection.read")
    return [rule_view(session, r, v, st) for r, v, st in _current_rules(session, actor.org_id)]


def rule_detail(session: Session, actor: User, rule_id: uuid.UUID) -> dict:
    rule = get_rule(session, actor, rule_id)
    _require(session, actor, "detection.read", "rule", rule.id)
    runs = list(session.scalars(select(TestRun).where(TestRun.rule_id == rule.id).order_by(TestRun.ran_at.desc(), TestRun.id).limit(20)))
    return {**rule_view(session, rule),
            "versions": [{"version": x.version, "sha256": x.content_sha256, "engine_support": x.engine_support, "change_note": x.change_note,
                          "created_at": aware(x.created_at).isoformat(), "content": x.content} for x in versions(session, rule)],
            "tests": [{"id": str(t.id), "name": t.name, "kind": t.kind, "event": t.event} for t in _tests(session, rule)],
            "runs": [{"id": str(r.id), "version": r.version, "passed": r.passed, "results": r.results, "regressions": r.regressions,
                      "ran_at": aware(r.ran_at).isoformat()} for r in runs]}


def _observed(session: Session, org) -> dict[str, dict]:
    """Techniques seen in incident evidence tags and approved RCAs, with the incidents and (when the source is registered) domains."""
    reg = {t.name.lower(): t.domain for t in session.scalars(select(TelemetrySource).where(TelemetrySource.org_id == org))}
    sev = {i.id: i.severity for i in session.scalars(select(Incident).where(Incident.org_id == org))}
    obs: dict[str, dict] = {}

    def note(tech: str, incident_id, domain: str | None):
        o = obs.setdefault(tech, {"incidents": set(), "domains": set(), "severity": 9})
        o["incidents"].add(str(incident_id))
        o["domains"].add(domain or "unmapped")
        o["severity"] = min(o["severity"], sev.get(incident_id) or 9)

    for e in session.scalars(select(Evidence).where(Evidence.org_id == org)):
        t = e.normalized.get("mitre_technique")
        if t and sg.TECHNIQUE.match(str(t)):
            note(str(t), e.incident_id, reg.get(e.source_system.lower()))
    for r in session.scalars(select(RootCauseAnalysis).where(RootCauseAnalysis.org_id == org, RootCauseAnalysis.status == "approved")):
        for cz in r.causes:
            for t in cz.get("mitre_techniques", []):
                note(t, r.incident_id, None)
    return obs


def coverage(session: Session, actor: User) -> dict:
    _require(session, actor, "detection.read")
    org = actor.org_id
    rules = _current_rules(session, org)
    tel = {t.name.lower(): t for t in session.scalars(select(TelemetrySource).where(TelemetrySource.org_id == org))}

    def tel_ok(v: RuleVersion) -> tuple[bool, str | None]:
        if not v.meta["telemetry_sources"]:
            return False, "rule declares no telemetry sources, so effectiveness cannot be established"
        bad = [f"{s} ({tel[s.lower()].status if s.lower() in tel else 'not registered'})" for s in v.meta["telemetry_sources"]
               if s.lower() not in tel or tel[s.lower()].status != "active"]
        return (not bad, f"required telemetry not active: {', '.join(bad)}" if bad else None)

    def assess(domain: str, tech: str) -> dict:
        mapped = [(r, v, st) for r, v, st in rules if tech in v.meta["mitre"] and (domain == "unmapped" or r.domain == domain)]
        if not mapped:
            return {"effective": False, "reasons": ["no rule maps this technique"], "rule_ids": []}
        reasons, effective = [], False
        for r, v, st in mapped:
            ok, why = tel_ok(v)
            if st["status"] == "validated" and ok:
                effective = True
            else:
                reasons.append(f"{r.name}: "  ("; ".join(x for x in (None if st["status"] == "validated" else f"{st['status']} ({st['reason']})", why) if x)))
        return {"effective": effective, "reasons": [] if effective else reasons, "rule_ids": [str(r.id) for r, _, _ in mapped]}

    wanted: dict[tuple[str, str], dict] = {}
    for t in session.scalars(select(CoverageTarget).where(CoverageTarget.org_id == org)):
        wanted[(t.domain, t.technique)] = {"origin": "target", "priority": t.priority, "incidents": []}
    for tech, o in _observed(session, org).items():
        for d in o["domains"]:
            w = wanted.setdefault((d, tech), {"origin": "observed", "priority": min(o["severity"], 3) if o["severity"] < 9 else 3, "incidents": []})
            w["incidents"] = sorted(set(w["incidents"]) | o["incidents"])
            if w["origin"] == "target":
                w["origin"] = "targetobserved"
    gaps, covered = [], []
    for (d, tech), w in sorted(wanted.items()):
        a = assess(d, tech)
        row = {"domain": d, "technique": tech, "origin": w["origin"], "priority": w["priority"], "incidents": w["incidents"], **a}
        (covered if a["effective"] else gaps).append(row)
    matrix = []
    for d in DOMAINS:
        rs = [(r, v, st) for r, v, st in rules if r.domain == d]
        ts = [t for t in tel.values() if t.domain == d]
        declared = sorted({m for _, v, _ in rs for m in v.meta["mitre"]})
        matrix.append({"domain": d, "rules": len(rs),
                       "validated": sum(st["status"] == "validated" for *_, st in rs),
                       "failed_or_stale": sum(st["status"] in ("failed", "stale") for *_, st in rs),
                       "unvalidated_or_incomplete": sum(st["status"] in ("unvalidated", "incomplete") for *_, st in rs),
                       "untestable": sum(st["status"] == "untestable" for *_, st in rs),
                       "telemetry": {s: sum(t.status == s for t in ts) for s in TELEMETRY_STATUS},
                       "declared_techniques": declared,
                       "effective_techniques": sorted({t for t in declared if assess(d, t)["effective"]}),
                       "gaps": sum(g["domain"] == d for g in gaps)})
    return {"as_of": now().isoformat(), "matrix": matrix, "gaps": gaps, "covered": covered,
            "note": "Effective coverage needs a validated rule AND every declared telemetry source marked active. Declared coverage alone is never counted."}


def recommendations(session: Session, actor: User) -> list[dict]:
    _require(session, actor, "detection.read")
    recs: list[dict] = []
    cov = coverage(session, actor)
    for g in cov["gaps"]:
        recs.append({"type": "close_coverage_gap", "priority_hint": g["priority"], "title": f"Detect {g['technique']} in {g['domain']}",
                     "reason": "; ".join(g["reasons"]), "refs": {"technique": g["technique"], "domain": g["domain"], "rule_ids": g["rule_ids"], "incident_ids": g["incidents"]}})
    rules = _current_rules(session, actor.org_id)
    for r, v, st in rules:
        if st["status"] == "incomplete":
            recs.append({"type": "add_tests", "priority_hint": 3, "title": f"Add tests for {r.name}", "reason": st["reason"], "refs": {"rule_ids": [str(r.id)]}})
        fb = feedback_stats(session, r)
        if fb["false_positive_rate"] is not None and fb["false_positive_rate"] >= FP_TUNE_THRESHOLD:
            recs.append({"type": "tune_rule", "priority_hint": 2, "title": f"Tune {r.name}", "refs": {"rule_ids": [str(r.id)]},
                         "reason": f"false-positive rate {fb['false_positive_rate']:.0%} over {fb['decided']} decided alerts"})
    for m in list_missed_detections(session, actor):
        recs.append({"type": "address_missed_detection", "priority_hint": 2, "title": f"Missed detection: {m['description'][:80]}",
                     "reason": "; ".join(m["causes"]), "refs": {"incident_ids": [m["incident_id"]], "technique": m["technique"], "rule_ids": m["rule_ids"]}})
    return sorted(recs, key=lambda r: (r["priority_hint"], r["title"]))
