"""Reporting engine (sections 25.6-25.7). Every report is generated from persisted records only.
Gaps become explicit `missing_information` entries, never invented text. The platform makes no legal
determination and sends no notification."""
from __future__ import annotations

import csv
import io
import uuid
from types import SimpleNamespace
from xml.sax.saxutils import escape

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain import audit
from app.domain.enums import Role
from app.domain.evidence import sha256_hex
from app.models import (
    ActionRequest, ActionVerification, ApprovalRecord, Decision, Evidence, Finding, Handoff, Improvement, Incident,
    IncidentTransition, Inspection, HuntSession, Lesson, RemediationAction, Report, RiskAcceptance, RootCauseAnalysis,
    Task, User, Workstream, aware, now,
)
from app.services import Conflict, Invalid, NotFound, _deny, _require, get_incident

TYPES = ("executive", "technical", "forensic", "pir", "management_action", "regulatory_impact")
TITLES = {"executive": "Executive Incident Report", "technical": "Technical Incident Report",
          "forensic": "Forensic Investigation Report", "pir": "Post-Incident Review",
          "management_action": "Management Action Report", "regulatory_impact": "Regulatory and Customer Impact Assessment"}
BASES = {"fact", "corroborated", "hypothesis", "unknown", "contradictory", "assumption"}
PRIORITY = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
RESOLVED = ("verified", "closed", "risk_accepted")
PRIVILEGED = (Role.COMMANDER, Role.ADMIN)


def _item(text: str, basis: str = "fact", refs=None) -> dict:
    return {"text": text, "basis": basis, "refs": [str(r) for r in (refs or [])]}


def _sec(title: str, items=None, data=None) -> dict:
    s = {"title": title, "items": items or []}
    if data is not None:
        s["data"] = data
    return s


def _iso(d) -> str:
    return aware(d).isoformat() if d else "none"


def _secs(a, b) -> float | None:
    return (aware(a) - aware(b)).total_seconds() if a and b else None


# ------------------------------------------------------------------ context
def _load(session: Session, inc: Incident) -> SimpleNamespace:
    org = inc.org_id

    def rows(model, order=None):
        q = select(model).where(model.org_id == org, model.incident_id == inc.id).execution_options(populate_existing=True)
        return list(session.scalars(q.order_by(order) if order is not None else q))

    def by_ids(model, col, ids):
        if not ids:
            return []
        return list(session.scalars(select(model).where(model.org_id == org, col.in_(ids)).execution_options(populate_existing=True)))

    c = SimpleNamespace(inc=inc)
    c.evidence, c.findings = rows(Evidence, Evidence.event_ts), rows(Finding, Finding.created_at)
    c.decisions, c.workstreams, c.tasks = rows(Decision, Decision.at), rows(Workstream), rows(Task)
    c.actions = rows(ActionRequest, ActionRequest.created_at)
    c.approvals = by_ids(ApprovalRecord, ApprovalRecord.action_id, [a.id for a in c.actions])
    c.transitions, c.handoffs = rows(IncidentTransition, IncidentTransition.at), rows(Handoff, Handoff.created_at)
    c.inspections, c.hunts = rows(Inspection, Inspection.created_at), rows(HuntSession, HuntSession.created_at)
    c.rcas = rows(RootCauseAnalysis, RootCauseAnalysis.version)
    c.remediation = rows(RemediationAction, RemediationAction.created_at)
    rids = [r.id for r in c.remediation]
    c.acceptances = by_ids(RiskAcceptance, RiskAcceptance.action_id, rids)
    c.verifications = by_ids(ActionVerification, ActionVerification.action_id, rids)
    c.lessons, c.improvements = rows(Lesson, Lesson.created_at), rows(Improvement)
    return c


def exposure(c) -> tuple[str, dict]:
    dp = [i for i in c.inspections if i.category == "data_protection"]
    for status in ("confirmed", "suspected", "unsubstantiated"):
        hit = next((i for i in dp if i.data_exposure == status), None)
        if hit:
            n = len(hit.data_exposure_evidence)
            text = {"confirmed": f"Data exposure is CONFIRMED per data-protection inspection {hit.id}, citing {n} evidence item(s).",
                    "suspected": f"Data exposure is SUSPECTED, not confirmed (inspection {hit.id}, {n} evidence item(s)).",
                    "unsubstantiated": f"No data exposure was substantiated within the inspected scope (inspection {hit.id}); this is not a guarantee of absence."}[status]
            basis = {"confirmed": "fact", "suspected": "hypothesis", "unsubstantiated": "fact"}[status]
            return status, _item(text, basis, [hit.id, *hit.data_exposure_evidence])
    return "not_determined", _item("No data exposure determination has been recorded.", "unknown")


def response_metrics(c) -> dict:
    first = lambda stage: next((t.at for t in c.transitions if t.to_stage == stage), None)  # noqa: E731
    declared, containing, closed = first("declared"), first("containing"), first("closed")
    detected = min((aware(e.event_ts) for e in c.evidence), default=None)
    approvals = {}
    for ap in c.approvals:
        approvals.setdefault(ap.action_id, []).append(ap.at)
    lat = [_secs(min(approvals[a.id], key=aware), a.created_at) for a in c.actions if a.id in approvals]
    return {"detection_to_declaration_s": _secs(declared, detected),
            "declaration_to_containment_s": _secs(containing, declared),
            "containment_to_closure_s": _secs(closed, containing),
            "approval_latency_avg_s": (sum(lat) / len(lat)) if lat else None,
            "synthetic": c.inc.is_synthetic}


def _timeline(c) -> list[dict]:
    ev = [(c.inc.created_at, f"Incident created ({c.inc.category})", c.inc.id)]
    ev += [(t.at, f"Stage {t.from_stage} -> {t.to_stage}", t.id) for t in c.transitions]
    ev += [(a.executed_at, f"Action executed: {a.kind} (level {a.level})", a.id) for a in c.actions if a.executed_at]
    ev += [(h.resolved_at, f"Command handoff acknowledged", h.id) for h in c.handoffs if h.status == "acknowledged" and h.resolved_at]
    ev += [(i.completed_at, f"Inspection completed: {i.category}", i.id) for i in c.inspections if i.completed_at]
    ev += [(h.ran_at, f"Residual hunt run: {h.assessment}", h.id) for h in c.hunts if h.ran_at]
    return [_item(f"{_iso(t)}  {text}", "fact", [r]) for t, text, r in sorted(ev, key=lambda x: aware(x[0]))]


def _finding_items(c, kinds=None):
    return [_item(f.statement + (f" (unknowns: {'; '.join(f.unknowns)})" if f.unknowns else ""), f.kind, [f.id, *f.evidence_ids])
            for f in c.findings if not kinds or f.kind in kinds]


def _containment(c) -> list[dict]:
    items = [_item(f"{a.kind} (level {a.level}): {a.status}" + (" [SIMULATED dry-run, no external change]" if a.execution_result.get("simulated") else ""),
                   "fact", [a.id]) for a in c.actions if a.level >= 2]
    return items or [_item("No containment actions have been recorded.", "unknown")]


def _remediation_summary(c) -> list[dict]:
    if not c.remediation:
        return [_item("No corrective actions have been recorded.", "unknown")]
    by, pr = {}, {}
    for r in c.remediation:
        by[r.status] = by.get(r.status, 0) + 1
        pr[PRIORITY[r.priority]] = pr.get(PRIORITY[r.priority], 0) + 1
    return [_item(f"{len(c.remediation)} corrective actions; by priority {pr}; by status {by}"),
            _item(f"Verified or closed: {sum(r.status in ('verified','closed') for r in c.remediation)}; "
                  f"implemented but not verified: {sum(r.status in ('implemented','pending_verification') for r in c.remediation)}")]


def _residual(c) -> list[dict]:
    items = [_item(f"[{i.category}] {r}", "fact", [i.id]) for i in c.inspections for r in i.residual_risks]
    items = [_item(f"Residual hunt assessment: {h.assessment}", "fact", [h.id]) for h in c.hunts if h.status == "completed"]
    return items


def _latest_rca(c):
    return c.rcas[-1] if c.rcas else None


# ------------------------------------------------------------------ builders
def _meta_section(c) -> dict:
    i = c.inc
    return _sec("Incident metadata", [
        _item(f"{i.title} (category {i.category})", "fact", [i.id]),
        _item(f"Severity: {('SEV-' + str(i.severity)) if i.severity else 'not assessed'}; stage: {i.stage}", "fact", [i.id]),
        _item(f"Commander: {i.commander_id or 'unassigned'}", "fact", [i.id])])


def build_executive(c, missing: list) -> list[dict]:
    status, exp = exposure(c)
    missing += ["business impact is not recorded in the platform", "customer impact is not recorded in the platform"]
    if status == "not_determined":
        missing.append("data exposure determination not recorded")
    entities = sorted({e.affected_entity for e in c.evidence})
    pending = [_item(f"Approval pending: {a.kind} (level {a.level})", "fact", [a.id]) for a in c.actions if a.status == "pending_approval"]
    pending += [_item(f"Handoff awaiting acknowledgement by {h.to_commander_id}", "fact", [h.id]) for h in c.handoffs if h.status == "pending"]
    if not pending:
        pending = [_item("No decisions are recorded as pending.", "unknown")]
    return [
        _meta_section(c),
        _sec("Business and customer impact", [_item("Not recorded in the platform.", "unknown")]),
        _sec("Systems affected", [_item(e, "fact") for e in entities] or [_item("No affected entities recorded.", "unknown")]),
        _sec("Data exposure assessment", [exp], {"status": status}),
        _sec("Incident timeline (milestones)", _timeline(c)),
        _sec("Containment status", _containment(c)),
        _sec("Recovery status", [_item(f"Incident stage: {c.inc.stage}")] + _remediation_summary(c)[:1]),
        _sec("Residual risks", _residual(c) or [_item("No inspection or hunt results are recorded.", "unknown")]),
        _sec("Decisions required", pending),
        _sec("Corrective action summary", _remediation_summary(c)),
    ]


def build_technical(c, missing: list) -> list[dict]:
    first = c.evidence[0] if c.evidence else None
    if not first:
        missing.append("no evidence is recorded for this incident")
    rca = _latest_rca(c)
    techs = sorted({t for r in c.rcas for cz in r.causes for t in cz.get("mitre_techniques", [])}
                   | {e.normalized.get("mitre_technique") for e in c.evidence if e.normalized.get("mitre_technique")})
    iocs = [_item(f"{x['type']}: {x['value']}", "fact", [h.id]) for h in c.hunts for x in h.indicators]
    if not iocs:
        missing.append("no indicators of compromise were recorded (no hunt sessions)")
    if not techs:
        missing.append("no ATT&CK techniques are supported by recorded evidence or analysis")
    verif = [_item(f"[{i.category}] verification status: {i.verification_status}", "fact", [i.id]) for i in c.inspections]
    rv = [_item(f"{r.title}: {r.status}", "fact", [r.id]) for r in c.remediation if r.status in RESOLVED or r.status == "pending_verification"]
    return [
        _meta_section(c),
        _sec("Initial alert and detection source", [_item(f"{first.event_type} from {first.source_system} at {_iso(first.event_ts)}", "fact", [first.id])] if first
             else [_item("No evidence recorded.", "unknown")]),
        _sec("Technical investigation: findings and hypotheses", _finding_items(c) or [_item("No findings recorded.", "unknown")]),
        _sec("Evidence references", [_item(f"{e.source_system}/{e.source_event_id} {e.event_type} on {e.affected_entity}", "fact", [e.id]) for e in c.evidence]),
        _sec("Indicators of compromise", iocs or [_item("None recorded.", "unknown")]),
        _sec("Affected infrastructure", [_item(e, "fact") for e in sorted({e.affected_entity for e in c.evidence})] or [_item("None recorded.", "unknown")]),
        _sec("Attack techniques (evidence-supported only)", [_item(t, "fact") for t in techs] or [_item("None supported by evidence.", "unknown")]),
        _sec("Attack chain (latest analysis)", [_item(f"{s['phase']}: {s['statement']}", "fact", s["evidence_ids"]) for s in (rca.attack_chain if rca else [])]
             or [_item("No attack chain has been recorded.", "unknown")]),
        _sec("Containment, eradication and recovery activities", _containment(c)  _timeline(c)[-3:]),
        _sec("Recovery validation", verif + rv or [_item("No validation results recorded.", "unknown")]),
        _sec("Residual threat assessment", [_item(f"{h.assessment}; limitations: {'; '.join(h.coverage_limitations)}", "fact", [h.id]) for h in c.hunts if h.status == "completed"]
             or [_item("No residual hunt has been completed.", "unknown")]),
        _sec("Technical recommendations", [_item(a, "fact", [i.id]) for i in c.inspections for a in i.recommended_actions]
              [_item(f"Open corrective action: {r.title}", "fact", [r.id]) for r in c.remediation if r.status not in RESOLVED] or [_item("None recorded.", "unknown")]),
    ]


def build_forensic(c, missing: list) -> list[dict]:
    inv, bad = [], []
    for e in c.evidence:
        ok = sha256_hex(e.raw_canonical) == e.raw_sha256
        if not ok:
            bad.append(str(e.id))
        inv.append(_item(f"{e.source_system}/{e.source_event_id} | {e.event_type} | {e.affected_entity} | event {_iso(e.event_ts)} | "
                         f"ingested {_iso(e.ingested_at)} | via {e.collection_method} | sha256 {e.raw_sha256[:16]}... | "
                         f"integrity {'VERIFIED' if ok else 'MISMATCH'}" + (" | SYNTHETIC" if e.is_synthetic else ""), "fact", [e.id]))
    if not c.evidence:
        missing.append("no evidence is recorded for this incident")
    limits = [_item(l, "fact", [h.id]) for h in c.hunts for l in h.coverage_limitations]
    questions = [_item(u, "unknown", [f.id]) for f in c.findings for u in f.unknowns]
    questions += [_item(f"[{i.category}] {ch['check']}: no fresh telemetry", "unknown", [i.id]) for i in c.inspections for ch in i.checks if ch["status"] == "inconclusive"]
    if not limits:
        missing.append("no telemetry coverage limitations were recorded (no hunt sessions)")
    return [
        _meta_section(c),
        _sec("Evidence inventory and provenance", inv or [_item("No evidence recorded.", "unknown")]),
        _sec("Integrity summary", [_item(f"{len(c.evidence) - len(bad)} of {len(c.evidence)} evidence records match their ingestion hash; mismatches: {bad or 'none'}",
                                         "fact" if not bad else "contradictory")], {"mismatched_evidence_ids": bad}),
        _sec("Investigation methodology", [_item("Events were correlated by analysts and agents through findings that cite evidence ids; agents may only propose, never confirm.", "fact")]),
        _sec("Event correlation", _finding_items(c, ("corroborated", "confirmed")) or [_item("No correlated findings recorded.", "unknown")]),
        _sec("Relevant timestamps", _timeline(c)),
        _sec("Findings", _finding_items(c) or [_item("No findings recorded.", "unknown")]),
        _sec("Limitations", limits or [_item("None recorded.", "unknown")]),
        _sec("Outstanding investigative questions", questions or [_item("None recorded.", "unknown")]),
    ]


def build_pir(c, missing: list) -> list[dict]:
    m = response_metrics(c)
    rca = _latest_rca(c)
    cause_items = [_item(f"[{cz['kind']}] {cz['statement']}", "fact" if cz["kind"] != "unconfirmed" else "hypothesis", cz["evidence_ids"])
                   for cz in (rca.causes if rca else [])]
    if not rca:
        missing.append("no root cause analysis exists")
    elif rca.root_cause_status == "undetermined":
        missing.append("root cause is recorded as undetermined")
    sections = [
        _meta_section(c),
        _sec("What happened", _finding_items(c, ("confirmed", "corroborated")) or [_item("No confirmed findings recorded.", "unknown")]),
        _sec("Why it happened", cause_items or [_item("No causal analysis recorded.", "unknown")]),
    ]
    first = c.evidence[0] if c.evidence else None
    sections.append(_sec("How it was detected", [_item(f"First recorded evidence: {first.event_type} from {first.source_system} at {_iso(first.event_ts)}", "fact", [first.id])] if first
                         else [_item("No evidence recorded.", "unknown")]))
    coord = [_item(f"Workstream {w.name}: {w.status}", "fact", [w.id]) for w in c.workstreams]
    coord += [_item(f"Tasks: {sum(t.status == 'done' for t in c.tasks)} done of {len(c.tasks)}")] if c.tasks else []
    coord += [_item(f"Handoff {h.status}: {h.from_commander_id} -> {h.to_commander_id}", "fact", [h.id]) for h in c.handoffs]
    coord += [_item(f"Decision: {d.title} -> {d.chosen_option}", "fact", [d.id, *d.evidence_ids]) for d in c.decisions]
    sections.append(_sec("How response was coordinated", coord or [_item("No coordination records.", "unknown")]))
    worked = [_item(f"[{l.aspect}] {l.observation}", "fact", [l.id, *l.evidence_ids]) for l in c.lessons if l.verdict == "worked_well"]
    not_worked = [_item(f"[{l.aspect}] {l.observation}", "fact", [l.id, *l.evidence_ids]) for l in c.lessons if l.verdict == "needs_improvement"]
    for title, items, label in (("What worked well", worked, "worked-well observations"), ("What did not work well", not_worked, "needs-improvement observations")):
        if not items:
            missing.append(f"no {label} have been recorded")
        sections.append(_sec(title, items or [_item("None recorded.", "unknown")]))
    sections.append(_sec("Where delays occurred (computed from recorded timestamps)", [
        _item(f"{k}: {('%.0f s' % v) if isinstance(v, (int, float)) else 'not computable'}", "fact") for k, v in m.items() if k != "synthetic"], m))
    for title, aspect in (("Decision quality assessment", "decision_quality"), ("Communication effectiveness", "communication"),
                          ("Detection effectiveness", "detection"), ("Containment effectiveness", "containment"), ("Recovery effectiveness", "recovery")):
        items = [_item(f"{l.verdict}: {l.observation}", "fact", [l.id]) for l in c.lessons if l.aspect == aspect]
        if not items:
            missing.append(f"no recorded assessment of {aspect}")
        sections.append(_sec(title, items or [_item("No assessment recorded.", "unknown")]))
    sections.append(_sec("Corrective actions, owners and target dates", [
        _item(f"{r.title} | owner {r.owner_id or 'UNASSIGNED'} | due {_iso(r.due_at)} | {r.status}", "fact", [r.id]) for r in c.remediation]
        or [_item("None recorded.", "unknown")]))
    sections.append(_sec("Improvements", [_item(f"{i.title} | owner {i.owner_id} | P{i.priority} | target {_iso(i.target_date)} | {i.status}", "fact", [i.id])
                                          for i in c.improvements] or [_item("None recorded.", "unknown")]))
    return sections


def build_management(c, missing: list) -> list[dict]:
    open_ = [r for r in c.remediation if r.status != "closed"]
    if not c.remediation:
        missing.append("no corrective actions are recorded for this incident")
    line = lambda r: f"{r.title} | owner {r.owner_id or 'UNASSIGNED'} | due {_iso(r.due_at)} | {r.status} | {PRIORITY[r.priority]}"  (" (provisional)" if r.priority_provisional else "")  # noqa: E731
    at = now()
    return [
        _meta_section(c),
        _sec("Outstanding corrective actions", [_item(line(r), "fact", [r.id]) for r in open_] or [_item("None outstanding.", "unknown")]),
        _sec("Priorities", [_item(f"{PRIORITY[p]}: {sum(r.priority == p for r in c.remediation)}") for p in (1, 2, 3, 4)]),
        _sec("Dependencies", [_item(f"{r.title} depends on {len(r.dependencies)} action(s)", "fact", [r.id, *r.dependencies]) for r in c.remediation if r.dependencies] or [_item("None.", "unknown")]),
        _sec("Blockers", [_item(f"{r.title}: {r.blocked_reason}", "fact", [r.id]) for r in c.remediation if r.status == "blocked"] or [_item("None.", "unknown")]),
        _sec("Verification status", [_item(f"{r.title}: {'VERIFIED' if r.status in ('verified','closed') else 'NOT VERIFIED'} ({r.status})", "fact", [r.id]) for r in c.remediation]
             or [_item("None.", "unknown")]),
        _sec("Accepted risks", [_item(f"Risk accepted until {_iso(a.review_at)}; controls: {'; '.join(a.compensating_controls)}; status {a.status}", "fact", [a.id, a.action_id])
                                for a in c.acceptances] or [_item("None.", "unknown")]),
        _sec("Escalations and overdue work", [_item(f"{r.title}: escalated {r.escalation_count}x"  (", OVERDUE" if r.due_at and aware(r.due_at) < at and r.status not in RESOLVED else ""), "fact", [r.id])
                                              for r in c.remediation if r.escalation_count or (r.due_at and aware(r.due_at) < at and r.status not in RESOLVED)] or [_item("None.", "unknown")]),
    ]


def build_regulatory(c, missing: list) -> list[dict]:
    status, exp = exposure(c)
    missing += ["affected jurisdictions are not recorded in the platform", "number and identity of affected data subjects are not recorded in the platform"]
    if status == "not_determined":
        missing.append("data exposure determination not recorded")
    first = min((aware(e.event_ts) for e in c.evidence), default=None)
    declared = next((t.at for t in c.transitions if t.to_stage == "declared"), None)
    if status in ("confirmed", "suspected"):
        flag = _item(f"Evidence indicates {status} data exposure. Potential reporting obligations may apply; refer to authorized legal, privacy and compliance personnel for determination.", "hypothesis", exp["refs"])
    else:
        flag = _item("No data exposure is established. The platform flags no potential obligation; this is not a legal conclusion.", "unknown")
    return [
        _meta_section(c),
        _sec("Platform determination status", [_item("The platform has made NO legal determination and has sent NO regulatory or customer notification.", "fact")],
             {"determination": "not_made_by_platform", "notification_sent": False, "review_required_by": "legal, privacy and compliance personnel"}),
        _sec("Evidence-based facts relevant to reporting", [
            exp, _item(f"Earliest recorded evidence event: {_iso(first)}", "fact"), _item(f"Incident declared: {_iso(declared)}", "fact" if declared else "unknown"),
            *[_item(f"Affected entity: {e}", "fact") for e in sorted({e.affected_entity for e in c.evidence})]], {"exposure_status": status}),
        _sec("Potentially applicable reporting obligations (flag for review only)", [flag]),
    ]


BUILDERS = {"executive": build_executive, "technical": build_technical, "forensic": build_forensic, "pir": build_pir,
            "management_action": build_management, "regulatory_impact": build_regulatory}


# ------------------------------------------------------------------ workflow
def get_report(session: Session, actor: User, report_id: uuid.UUID) -> Report:
    r = session.scalars(select(Report).where(Report.id == report_id, Report.org_id == actor.org_id)).first()
    if not r:
        raise NotFound("report not found")
    _require(session, actor, "report.read", "report", r.id)
    return r


def list_reports(session: Session, actor: User, incident_id: uuid.UUID) -> list[Report]:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "report.read", "incident", inc.id)
    return list(session.scalars(select(Report).where(Report.incident_id == inc.id, Report.org_id == actor.org_id)
                                .order_by(Report.type, Report.version)))


def generate_report(session: Session, actor: User, incident_id: uuid.UUID, rtype: str) -> Report:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "report.generate", "incident", inc.id)
    if rtype not in TYPES:
        raise Invalid(f"report type must be one of {TYPES}")
    c = _load(session, inc)
    missing: list[str] = []
    sections = BUILDERS[rtype](c, missing)
    missing = list(dict.fromkeys(missing))
    refs = {"evidence": [str(e.id) for e in c.evidence], "findings": [str(f.id) for f in c.findings],
            "actions": [str(a.id) for a in c.actions], "inspections": [str(i.id) for i in c.inspections],
            "hunts": [str(h.id) for h in c.hunts], "rcas": [str(r.id) for r in c.rcas],
            "remediation": [str(r.id) for r in c.remediation]}
    latest = session.scalars(select(Report).where(Report.incident_id == inc.id, Report.org_id == actor.org_id, Report.type == rtype)
                             .order_by(Report.version.desc()).limit(1)).first()
    stamp = now()
    meta = {"incident_id": str(inc.id), "incident_title": inc.title, "report_type": rtype, "generated_at": stamp.isoformat(),
            "generated_by": str(actor.id), "generated_by_role": actor.role, "synthetic": inc.is_synthetic,
            "source": "persisted records only; gaps are listed under missing_information"}
    if latest and latest.status == "draft":
        notes = latest.content.get("notes", [])
        latest.content = {"meta": {**meta, "version": latest.version}, "sections": sections, "notes": notes}
        latest.missing_information, latest.source_refs, latest.generated_at, latest.synthetic = missing, refs, stamp, inc.is_synthetic
        r, event = latest, "report.regenerated"
    else:
        version = latest.version + 1 if latest else 1
        r = Report(org_id=actor.org_id, incident_id=inc.id, type=rtype, version=version, supersedes_id=latest.id if latest else None,
                   author_id=actor.id, author_role=actor.role, content={"meta": {**meta, "version": version}, "sections": sections, "notes": []},
                   missing_information=missing, source_refs=refs, synthetic=inc.is_synthetic, generated_at=stamp)
        session.add(r)
        event = "report.generated"
    session.flush()
    audit.record(session, actor.org_id, actor.id, event, "report", r.id,
                 {"type": rtype, "version": r.version, "missing": len(missing), "synthetic": inc.is_synthetic})
    session.commit()
    return r


def add_note(session: Session, actor: User, report_id: uuid.UUID, section: str, text: str, basis: str,
             evidence_ids: list[uuid.UUID] | None = None) -> Report:
    r = get_report(session, actor, report_id)
    _require(session, actor, "report.generate", "report", r.id)
    if r.status != "draft":
        raise Conflict(f"report is {r.status}; generate a new version to change it")
    if basis not in ("fact", "assumption", "hypothesis") or not text.strip():
        raise Invalid("a note needs text and a basis of fact, assumption or hypothesis")
    ids = list(set(evidence_ids or []))
    if ids:
        found = session.scalars(select(Evidence.id).where(Evidence.id.in_(ids), Evidence.incident_id == r.incident_id, Evidence.org_id == actor.org_id)).all()
        if len(found) != len(ids):
            raise Invalid("note cites evidence that does not exist in this incident")
    if basis == "fact" and not ids:
        raise Invalid("a note stated as fact must cite evidence")
    r.content = {**r.content, "notes": [*r.content.get("notes", []), {"section": section, "text": text, "basis": basis,
                                                                    "evidence_ids": [str(i) for i in ids], "author": str(actor.id), "at": now().isoformat()}]}
    audit.record(session, actor.org_id, actor.id, "report.note_added", "report", r.id, {"basis": basis})
    session.commit()
    return r


def review_report(session: Session, actor: User, report_id: uuid.UUID) -> Report:
    r = get_report(session, actor, report_id)
    _require(session, actor, "report.review", "report", r.id)
    if r.status != "draft":
        raise Conflict(f"report is {r.status}")
    if actor.id == r.author_id:
        _deny(session, actor, "report.review", "report", r.id, "reviewer must differ from the report author")
    r.status, r.reviewed_by, r.reviewed_at = "reviewed", actor.id, now()
    audit.record(session, actor.org_id, actor.id, "report.reviewed", "report", r.id, {"type": r.type, "version": r.version})
    session.commit()
    return r


def approve_report(session: Session, actor: User, report_id: uuid.UUID) -> Report:
    r = get_report(session, actor, report_id)
    _require(session, actor, "report.approve_regulatory" if r.type == "regulatory_impact" else "report.approve", "report", r.id)
    if r.status != "reviewed":
        raise Conflict(f"report is {r.status}, not reviewed")
    if actor.id == r.author_id:
        _deny(session, actor, "report.approve", "report", r.id, "approver must differ from the report author")
    r.status, r.approved_by, r.approved_at = "approved", actor.id, now()
    audit.record(session, actor.org_id, actor.id, "report.approved", "report", r.id, {"type": r.type, "version": r.version})
    session.commit()
    return r


# ------------------------------------------------------------------ export
def _versions(session: Session, r: Report) -> list[Report]:
    return list(session.scalars(select(Report).where(Report.incident_id == r.incident_id, Report.org_id == r.org_id, Report.type == r.type)
                                .order_by(Report.version)))


def export_json(session: Session, actor: User, report_id: uuid.UUID) -> dict:
    r = get_report(session, actor, report_id)
    audit_trail = [{"version": v.version, "status": v.status, "author": str(v.author_id), "generated_at": _iso(v.generated_at),
                    "reviewed_by": str(v.reviewed_by) if v.reviewed_by else None, "approved_by": str(v.approved_by) if v.approved_by else None}
                   for v in _versions(session, r)]
    return {"report_id": str(r.id), "incident_id": str(r.incident_id), "type": r.type, "version": r.version, "status": r.status,
            "generated_at": _iso(r.generated_at), "author_id": str(r.author_id), "author_role": r.author_role, "synthetic": r.synthetic,
            "reviewed_by": str(r.reviewed_by) if r.reviewed_by else None, "approved_by": str(r.approved_by) if r.approved_by else None,
            "content": r.content, "missing_information": r.missing_information, "source_refs": r.source_refs, "revision_trail": audit_trail}


def export_markdown(session: Session, actor: User, report_id: uuid.UUID) -> str:
    d = export_json(session, actor, report_id)
    status = d["status"].upper() + ("" if d["status"] == "approved" else " (NOT APPROVED)")
    L = [f"# {TITLES[d['type']]}: {d['content']['meta']['incident_title']}", "",
         f"- **Incident ID:** {d['incident_id']}", f"- **Report version:** {d['version']}", f"- **Approval status:** {status}",
         f"- **Generated:** {d['generated_at']}", f"- **Author:** {d['author_role']} {d['author_id']}",
         f"- **Reviewed by:** {d['reviewed_by'] or 'not reviewed'}", f"- **Approved by:** {d['approved_by'] or 'not approved'}"]
    if d["synthetic"]:
        L.append("- **DATA CLASSIFICATION: SYNTHETIC / SIMULATED**")
    L = +["", "Basis tags: [fact] recorded; [corroborated]/[confirmed] evidence-backed; [hypothesis] unverified; [unknown] not recorded; [assumption] human-stated.", ""]
    for s in d["content"]["sections"]:
        L += [f"## {s['title']}", ""]
        L += [f"- [{i['basis']}] {i['text']}" + (f" (refs: {', '.join(i['refs'][:6])}{'...' if len(i['refs']) > 6 else ''})" if i["refs"] else "") for i in s["items"]] + [""]
    L += ["## Missing information", ""] + ([f"- {m}" for m in d["missing_information"]] or ["- none identified"]) + [""]
    if d["content"].get("notes"):
        L += ["## Analyst notes", ""] + [f"- [{n['basis']}] ({n['section']}) {n['text']}" for n in d["content"]["notes"]] + [""]
    L += ["## Source references", "", f"- evidence: {len(d['source_refs'].get('evidence', []))}, findings: {len(d['source_refs'].get('findings', []))}, "
          f"actions: {len(d['source_refs'].get('actions', []))}, inspections: {len(d['source_refs'].get('inspections', []))}", "",
          "## Revision trail", ""] + [f"- v{v['version']}: {v['status']} (generated {v['generated_at']}, reviewed by {v['reviewed_by']}, approved by {v['approved_by']})" for v in d["revision_trail"]]
    return "\n".join(L)  "\n"


def export_pdf(session: Session, actor: User, report_id: uuid.UUID) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    md = export_markdown(session, actor, report_id)
    st = getSampleStyleSheet()
    flow = []
    for line in md.splitlines():
        if not line.strip():
            flow.append(Spacer(1, 4))
        elif line.startswith("# "):
            flow.append(Paragraph(escape(line[2:]), st["Title"]))
        elif line.startswith("## "):
            flow.append(Paragraph(escape(line[3:]), st["Heading2"]))
        else:
            flow.append(Paragraph(escape(line.replace("**", "")), st["BodyText"]))
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, title="REDWing report").build(flow)
    return buf.getvalue()


REGISTER_COLUMNS = ["action_id", "incident_id", "title", "category", "priority", "priority_provisional", "status", "owner_id",
                    "responsible_team", "approver_id", "due_at", "dependencies", "blocked_reason", "acceptance_criteria",
                    "verification_procedure", "verified_at", "closure_approved_by", "source_ref", "escalations", "auto_generated"]


def action_register_csv(session: Session, actor: User, incident_id: uuid.UUID | None = None) -> str:
    from app import remediation as rem
    _require(session, actor, "report.read")
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(REGISTER_COLUMNS)
    for a in rem.list_actions(session, actor, incident_id):
        w.writerow([a.id, a.incident_id, a.title, a.category, PRIORITY[a.priority], a.priority_provisional, a.status, a.owner_id or "",
                    a.responsible_team, a.approver_id or "", _iso(a.due_at) if a.due_at else "", ";".join(a.dependencies), a.blocked_reason,
                    a.acceptance_criteria, a.verification_procedure, _iso(a.verified_at) if a.verified_at else "",
                    a.closure_approved_by or "", a.source_ref or "", a.escalation_count, a.auto_generated])
    return out.getvalue()
