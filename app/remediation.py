"""Post-Incident Action Management Engine: actions, prioritization, plan approval, verification,
risk acceptance, escalation, metrics. Implemented != Verified != Closed."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.coordination import _human_owner
from app.domain import audit
from app.domain.enums import Role
from app.domain.remediation_rules import (
    GENERIC, NEEDS_PLAN_APPROVAL, RESOLVED, Category, Factors, Priority, RStatus, compute_priority,
    provisional_priority,
)
from app.models import (
    ActionVerification, Evidence, Finding, Incident, RemediationAction, RiskAcceptance, User, aware, now,
)
from app.services import Conflict, Forbidden, Invalid, NotFound, _deny, _require, get_incident

MATERIAL_KINDS = ("confirmed", "corroborated")
MAX_ACCEPTANCE_DAYS = 365
ESCALATION_COOLDOWN = dt.timedelta(hours=24)
PRIVILEGED = (Role.COMMANDER, Role.ADMIN)


def get_action(session: Session, actor: User, action_id: uuid.UUID) -> RemediationAction:
    a = session.scalars(select(RemediationAction).where(
        RemediationAction.id == action_id, RemediationAction.org_id == actor.org_id)).first()
    if not a:
        raise NotFound("remediation action not found")
    return a


def _ids(session: Session, actor: User, inc: Incident, ids: list[uuid.UUID]) -> list[str]:
    ids = list(set(ids))
    if ids:
        found = session.scalars(select(Evidence.id).where(
            Evidence.id.in_(ids), Evidence.incident_id == inc.id, Evidence.org_id == actor.org_id)).all()
        if len(found) != len(ids):
            raise Invalid("references evidence that does not exist in this incident")
    return [str(i) for i in ids]


def _is_overdue(a: RemediationAction, at: dt.datetime) -> bool:
    return bool(a.due_at and aware(a.due_at) < at and a.status not in RESOLVED)


def _log(session: Session, actor: User | None, a: RemediationAction, event: str, payload: dict | None = None):
    audit.record(session, a.org_id, actor.id if actor else None, event, "remediation", a.id, payload or {})


def create_action(session: Session, actor: User, incident_id: uuid.UUID, *, title: str, description: str,
                  category: Category, business_justification: str, finding_id: uuid.UUID | None = None,
                  evidence_ids: list[uuid.UUID] | None = None, owner_id: uuid.UUID | None = None,
                  responsible_team: str = "", approver_id: uuid.UUID | None = None,
                  due_at: dt.datetime | None = None, implementation_plan: str = "", acceptance_criteria: str = "",
                  verification_procedure: str = "", factors: Factors | None = None,
                  auto_generated: bool = False, source_ref: str | None = None) -> RemediationAction:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "remediation.create", "incident", inc.id)
    if Role(actor.role) == Role.AGENT and (owner_id or approver_id):
        _deny(session, actor, "remediation.assign", "incident", inc.id, "agents cannot assign owners or approvers")
    if not title.strip() or not business_justification.strip():
        raise Invalid("title and business justification are required")
    if owner_id:
        _human_owner(session, actor, owner_id)
    if approver_id:
        ap = _human_owner(session, actor, approver_id)
        if Role(ap.role) not in (Role.APPROVER, Role.COMMANDER, Role.ADMIN):
            raise Invalid("designated approver must hold an approving role")
    if finding_id and not session.scalars(select(Finding.id).where(
            Finding.id == finding_id, Finding.incident_id == inc.id, Finding.org_id == actor.org_id)).first():
        raise Invalid("finding does not belong to this incident")
    if factors:
        prio, score, why = compute_priority(factors)
        fdict = factors.model_dump()
    else:
        prio, why = provisional_priority(inc.severity)
        score, fdict = None, {}
    a = RemediationAction(
        org_id=actor.org_id, incident_id=inc.id, finding_id=finding_id, title=title, description=description,
        category=category.value, business_justification=business_justification, auto_generated=auto_generated,
        evidence_ids=_ids(session, actor, inc, evidence_ids or []), factors=fdict, score=score,
        priority=int(prio), priority_rationale=why, priority_provisional=factors is None, owner_id=owner_id,
        responsible_team=responsible_team, approver_id=approver_id, due_at=due_at,
        implementation_plan=implementation_plan, acceptance_criteria=acceptance_criteria,
        verification_procedure=verification_procedure,
        status=(RStatus.ASSIGNED if owner_id else RStatus.OPEN).value, created_by=actor.id, source_ref=source_ref)
    session.add(a)
    session.flush()
    _log(session, actor, a, "remediation.created", {"title": title, "priority": int(prio),
                                                    "provisional": a.priority_provisional, "finding": str(finding_id)})
    session.commit()
    return a


def generate_from_findings(session: Session, actor: User, incident_id: uuid.UUID) -> list[RemediationAction]:
    """One action per confirmed/corroborated finding. Hypotheses are not material. Idempotent per finding."""
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "remediation.create", "incident", inc.id)
    have = set(session.scalars(select(RemediationAction.finding_id).where(
        RemediationAction.incident_id == inc.id, RemediationAction.org_id == actor.org_id)).all())
    created = []
    for f in session.scalars(select(Finding).where(Finding.incident_id == inc.id, Finding.org_id == actor.org_id,
                                                   Finding.kind.in_(MATERIAL_KINDS)).order_by(Finding.created_at)):
        if f.id in have:
            continue
        created.append(create_action(
            session, actor, inc.id, title=f"Remediate: {f.statement[:240]}",
            description=f"Generated from {f.kind} finding {f.id}: {f.statement}",
            category=Category.SECURITY, finding_id=f.id, evidence_ids=[uuid.UUID(i) for i in f.evidence_ids],
            business_justification=f"Auto-generated from {f.kind} finding {f.id}; justification to be refined by owner",
            auto_generated=True))
    return created


def assess_priority(session: Session, actor: User, action_id: uuid.UUID, factors: Factors) -> RemediationAction:
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.assess", "remediation", a.id)
    prio, score, why = compute_priority(factors)
    prev = a.priority
    a.factors, a.score, a.priority, a.priority_rationale, a.priority_provisional = (
        factors.model_dump(), score, int(prio), why, False)
    _log(session, actor, a, "remediation.priority_assessed", {"from": prev, "to": int(prio), **why})
    session.commit()
    return a


def assign(session: Session, actor: User, action_id: uuid.UUID, owner_id: uuid.UUID, due_at: dt.datetime | None = None,
           responsible_team: str | None = None, approver_id: uuid.UUID | None = None) -> RemediationAction:
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.assign", "remediation", a.id)
    if a.status in RESOLVED:
        raise Conflict(f"action is {a.status}")
    _human_owner(session, actor, owner_id)
    if approver_id:
        ap = _human_owner(session, actor, approver_id)
        if Role(ap.role) not in (Role.APPROVER, Role.COMMANDER, Role.ADMIN):
            raise Invalid("designated approver must hold an approving role")
        a.approver_id = approver_id
    a.owner_id = owner_id
    if due_at:
        a.due_at = due_at
    if responsible_team is not None:
        a.responsible_team = responsible_team
    if a.status == RStatus.OPEN.value:
        a.status = RStatus.ASSIGNED.value
    _log(session, actor, a, "remediation.assigned", {"owner": str(owner_id), "due_at": str(a.due_at)})
    session.commit()
    return a


def update_plan(session: Session, actor: User, action_id: uuid.UUID, *, implementation_plan: str | None = None,
                acceptance_criteria: str | None = None, verification_procedure: str | None = None,
                due_at: dt.datetime | None = None) -> RemediationAction:
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.update", "remediation", a.id)
    _owner_or_privileged(session, actor, a, "remediation.update")
    if a.status in RESOLVED:
        raise Conflict(f"action is {a.status}")
    for k, v in (("implementation_plan", implementation_plan), ("acceptance_criteria", acceptance_criteria),
                 ("verification_procedure", verification_procedure)):
        if v is not None:
            setattr(a, k, v)
    if due_at:
        a.due_at = due_at
    if a.status == RStatus.PENDING_APPROVAL.value:  # editing invalidates the pending approval request
        a.status = RStatus.ASSIGNED.value
    _log(session, actor, a, "remediation.plan_updated", {"status": a.status})
    session.commit()
    return a


def _owner_or_privileged(session: Session, actor: User, a: RemediationAction, what: str):
    if actor.id != a.owner_id and Role(actor.role) not in PRIVILEGED:
        _deny(session, actor, what, "remediation", a.id, "only the owner, commander or admin may do this")


def _deps_resolved(session: Session, actor: User, a: RemediationAction) -> list[str]:
    if not a.dependencies:
        return []
    rows = session.scalars(select(RemediationAction).where(
        RemediationAction.id.in_([uuid.UUID(d) for d in a.dependencies]), RemediationAction.org_id == actor.org_id))
    return [str(r.id) for r in rows if r.status not in RESOLVED]


def set_dependencies(session: Session, actor: User, action_id: uuid.UUID, dep_ids: list[uuid.UUID]) -> RemediationAction:
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.assign", "remediation", a.id)
    deps = list(set(dep_ids))
    if a.id in deps:
        raise Invalid("an action cannot depend on itself")
    rows = {r.id: r for r in session.scalars(select(RemediationAction).where(
        RemediationAction.id.in_(deps), RemediationAction.org_id == actor.org_id,
        RemediationAction.incident_id == a.incident_id))} if deps else {}
    if len(rows) != len(deps):
        raise Invalid("dependencies must be actions of the same incident")
    graph = {r.id: [uuid.UUID(d) for d in r.dependencies] for r in rows.values()}
    stack, seen = list(deps), set()
    while stack:  # cycle check: can any dependency reach back to this action?
        cur = stack.pop()
        if cur == a.id:
            raise Invalid("dependency cycle detected")
        if cur in seen:
            continue
        seen.add(cur)
        stack.extend(graph.get(cur, []))
    a.dependencies = [str(d) for d in deps]
    _log(session, actor, a, "remediation.dependencies_set", {"dependencies": a.dependencies})
    session.commit()
    return a


def transition(session: Session, actor: User, action_id: uuid.UUID, to: RStatus, reason: str = "") -> RemediationAction:
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.update", "remediation", a.id)
    if (a.status, to.value) not in GENERIC:
        raise Conflict(f"transition {a.status} -> {to.value} is not available here "
                       f"(verified/closed/risk_accepted/implemented use dedicated operations)")
    _owner_or_privileged(session, actor, a, f"remediation.{to.value}")
    if to == RStatus.BLOCKED and not reason.strip():
        raise Invalid("blocking requires a reason")
    if to in (RStatus.IN_PROGRESS, RStatus.PENDING_APPROVAL):
        if not a.owner_id:
            raise Conflict("action has no owner")
    if to == RStatus.PENDING_APPROVAL and not a.implementation_plan.strip():
        raise Conflict("submitting for approval requires an implementation plan")
    if to == RStatus.PENDING_VERIFICATION and not (a.acceptance_criteria.strip() and a.verification_procedure.strip()):
        raise Conflict("verification requires acceptance criteria and a verification procedure")
    if to == RStatus.IN_PROGRESS:
        if Priority(a.priority) in NEEDS_PLAN_APPROVAL and not a.plan_approved_at:
            raise Conflict("critical/high actions need an approved implementation plan before work starts")
        open_deps = _deps_resolved(session, actor, a)
        if open_deps:
            raise Conflict(f"unresolved dependencies: {open_deps}")
    prev = a.status
    a.status, a.blocked_reason = to.value, (reason if to == RStatus.BLOCKED else "")
    _log(session, actor, a, "remediation.transition", {"from": prev, "to": to.value, "reason": reason})
    session.commit()
    return a


def approve_plan(session: Session, actor: User, action_id: uuid.UUID, approve: bool = True,
                 comment: str = "") -> RemediationAction:
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.approve", "remediation", a.id)
    if a.status != RStatus.PENDING_APPROVAL.value:
        raise Conflict(f"action is {a.status}, not pending approval")
    if actor.id == a.owner_id:
        _deny(session, actor, "remediation.approve", "remediation", a.id, "owner cannot approve their own plan")
    if a.approver_id and actor.id != a.approver_id and Role(actor.role) != Role.ADMIN:
        _deny(session, actor, "remediation.approve", "remediation", a.id, "only the designated approver (or admin) may approve")
    if approve:
        open_deps = _deps_resolved(session, actor, a)
        if open_deps:
            raise Conflict(f"unresolved dependencies: {open_deps}")
        a.plan_approved_by, a.plan_approved_at, a.status = actor.id, now(), RStatus.IN_PROGRESS.value
    else:
        a.status = RStatus.ASSIGNED.value
    _log(session, actor, a, "remediation.plan_decision", {"approved": approve, "comment": comment, "status": a.status})
    session.commit()
    return a


def mark_implemented(session: Session, actor: User, action_id: uuid.UUID, completion_evidence: list[dict]) -> RemediationAction:
    """Owner says the work is done. This never verifies or closes anything."""
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.update", "remediation", a.id)
    _owner_or_privileged(session, actor, a, "remediation.implement")
    if a.status != RStatus.IN_PROGRESS.value:
        raise Conflict(f"action is {a.status}, not in progress")
    if not completion_evidence or not all(str(e.get("ref", "")).strip() for e in completion_evidence):
        raise Invalid("completion evidence (with a reference for each item) is required")
    a.completion_evidence, a.implemented_at, a.status = completion_evidence, now(), RStatus.IMPLEMENTED.value
    _log(session, actor, a, "remediation.implemented", {"evidence_items": len(completion_evidence)})
    session.commit()
    return a


def record_verification(session: Session, actor: User, action_id: uuid.UUID, checks: list[dict]) -> RemediationAction:
    """checks: [{name, passed, detail, evidence_ids}]. Passing needs post-implementation evidence the owner did not supply."""
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.verify", "remediation", a.id)
    if a.status != RStatus.PENDING_VERIFICATION.value:
        raise Conflict(f"action is {a.status}, not pending verification")
    if actor.id in (a.owner_id, a.created_by):
        _deny(session, actor, "remediation.verify", "remediation", a.id,
              "verification must be independent of the action's owner and creator")
    if not checks:
        raise Invalid("at least one check is required")
    inc = get_incident(session, actor, a.incident_id)
    norm = []
    for c in checks:
        name, passed = str(c.get("name", "")).strip(), bool(c.get("passed"))
        ev_ids = [uuid.UUID(str(i)) for i in c.get("evidence_ids", [])]
        if not name:
            raise Invalid("every check needs a name")
        if passed:
            if not ev_ids:
                raise Invalid(f"passing check {name!r} must cite evidence")
            _ids(session, actor, inc, ev_ids)
            for e in session.scalars(select(Evidence).where(Evidence.id.in_(ev_ids), Evidence.org_id == actor.org_id)):
                if aware(e.ingested_at) < aware(a.implemented_at):
                    raise Invalid(f"check {name!r} cites evidence collected before implementation")
                if e.added_by == a.owner_id:
                    raise Invalid(f"check {name!r} cites evidence supplied by the action owner")
        elif not str(c.get("detail", "")).strip():
            raise Invalid(f"failing check {name!r} needs a detail")
        norm.append({"name": name, "passed": passed, "detail": str(c.get("detail", "")),
                     "evidence_ids": [str(i) for i in ev_ids]})
    ok = all(c["passed"] for c in norm)
    session.add(ActionVerification(org_id=actor.org_id, action_id=a.id, verifier_id=actor.id, passed=ok, checks=norm))
    if ok:
        a.status, a.verified_at = RStatus.VERIFIED.value, now()
        _log(session, actor, a, "remediation.verified", {"checks": len(norm)})
    else:
        a.status, a.escalated_at, a.escalation_count = RStatus.REOPENED.value, now(), a.escalation_count + 1
        _log(session, actor, a, "remediation.verification_failed", {
            "failed": [c["name"] for c in norm if not c["passed"]], "escalated": True})
    session.commit()
    return a


def close_action(session: Session, actor: User, action_id: uuid.UUID, comment: str = "") -> RemediationAction:
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.close", "remediation", a.id)
    if a.status != RStatus.VERIFIED.value:
        raise Conflict(f"only verified actions can be closed (action is {a.status})")
    if actor.id == a.owner_id:
        _deny(session, actor, "remediation.close", "remediation", a.id, "owner cannot approve closure of their own action")
    a.status, a.closure_approved_by, a.closure_approved_at, a.closure_comment = (
        RStatus.CLOSED.value, actor.id, now(), comment)
    _log(session, actor, a, "remediation.closed", {"comment": comment})
    session.commit()
    return a


def reopen(session: Session, actor: User, action_id: uuid.UUID, reason: str) -> RemediationAction:
    a = get_action(session, actor, action_id)
    _require(session, actor, "remediation.reopen", "remediation", a.id)
    if a.status not in RESOLVED:
        raise Conflict(f"action is {a.status}")
    if not reason.strip():
        raise Invalid("reopening requires a reason")
    prev = a.status
    a.status, a.verified_at, a.closure_approved_by, a.closure_approved_at = RStatus.REOPENED.value, None, None, None
    _log(session, actor, a, "remediation.reopened", {"from": prev, "reason": reason})
    session.commit()
    return a


def accept_risk(session: Session, actor: User, action_id: uuid.UUID, *, risk_owner_id: uuid.UUID, justification: str,
                compensating_controls: list[str], review_at: dt.datetime) -> RemediationAction:
    a = get_action(session, actor, action_id)
    _require(session, actor, "risk.accept", "remediation", a.id)
    if Priority(a.priority) == Priority.CRITICAL and Role(actor.role) != Role.ADMIN:
        _deny(session, actor, "risk.accept_critical", "remediation", a.id, "accepting critical risk requires a security_admin")
    if a.status in RESOLVED:
        raise Conflict(f"action is {a.status}")
    _human_owner(session, actor, risk_owner_id)
    if actor.id == risk_owner_id:
        _deny(session, actor, "risk.accept", "remediation", a.id, "risk owner cannot approve their own risk acceptance")
    controls = [c.strip() for c in compensating_controls if c and c.strip()]
    if not justification.strip() or not controls:
        raise Invalid("justification and at least one compensating control are required")
    n = now()
    if aware(review_at) <= n or aware(review_at) > n + dt.timedelta(days=MAX_ACCEPTANCE_DAYS):
        raise Invalid(f"review date must be in the future and within {MAX_ACCEPTANCE_DAYS} days")
    session.add(RiskAcceptance(org_id=actor.org_id, action_id=a.id, risk_owner_id=risk_owner_id, approved_by=actor.id,
                               justification=justification, compensating_controls=controls, review_at=review_at))
    a.status = RStatus.RISK_ACCEPTED.value
    _log(session, actor, a, "remediation.risk_accepted", {"risk_owner": str(risk_owner_id), "review_at": str(review_at),
                                                          "controls": controls})
    session.commit()
    return a


def sweep_risk_acceptances(session: Session, actor: User, at: dt.datetime | None = None) -> list[uuid.UUID]:
    _require(session, actor, "remediation.sweep")
    at = at or now()
    reopened = []
    for r in session.scalars(select(RiskAcceptance).where(RiskAcceptance.org_id == actor.org_id,
                                                          RiskAcceptance.status == "active")):
        if aware(r.review_at) >= at:
            continue
        r.status = "expired"
        a = session.get(RemediationAction, r.action_id)
        if a and a.status == RStatus.RISK_ACCEPTED.value:
            a.status = RStatus.REOPENED.value
            reopened.append(a.id)
            _log(session, actor, a, "remediation.risk_acceptance_expired", {"acceptance": str(r.id)})
    session.commit()
    return reopened


def escalate_overdue(session: Session, actor: User, at: dt.datetime | None = None,
                     max_priority: Priority = Priority.CRITICAL) -> list[uuid.UUID]:
    """Records escalation on overdue actions (audited, cooldown 24h). Notification delivery is PLANNED."""
    _require(session, actor, "remediation.sweep")
    at = at or now()
    out = []
    for a in session.scalars(select(RemediationAction).where(RemediationAction.org_id == actor.org_id,
                                                             RemediationAction.priority <= int(max_priority))):
        if not _is_overdue(a, at):
            continue
        if a.escalated_at and aware(a.escalated_at) > at - ESCALATION_COOLDOWN:
            continue
        a.escalated_at, a.escalation_count = at, a.escalation_count + 1
        out.append(a.id)
        _log(session, actor, a, "remediation.escalated", {"priority": a.priority, "due_at": str(a.due_at),
                                                          "count": a.escalation_count})
    session.commit()
    return out


def closure_blockers(session: Session, inc: Incident) -> list[str]:
    """Section 25.10 item 7: critical actions still open must have an owner and a deadline."""
    return [str(a.id) for a in session.scalars(select(RemediationAction).where(
        RemediationAction.incident_id == inc.id, RemediationAction.org_id == inc.org_id,
        RemediationAction.priority == int(Priority.CRITICAL)))
        if a.status not in RESOLVED and (a.owner_id is None or a.due_at is None)]


def _row(a: RemediationAction, at: dt.datetime) -> dict:
    return {"id": str(a.id), "incident_id": str(a.incident_id), "title": a.title, "category": a.category,
            "priority": a.priority, "provisional": a.priority_provisional, "status": a.status,
            "owner_id": str(a.owner_id) if a.owner_id else None, "due_at": a.due_at, "overdue": _is_overdue(a, at),
            "blocked_reason": a.blocked_reason, "dependencies": a.dependencies, "escalations": a.escalation_count,
            "complexity": a.factors.get("implementation_complexity"), "auto_generated": a.auto_generated}


def list_actions(session: Session, actor: User, incident_id: uuid.UUID | None = None) -> list[RemediationAction]:
    q = select(RemediationAction).where(RemediationAction.org_id == actor.org_id)
    if incident_id:
        get_incident(session, actor, incident_id)
        q = q.where(RemediationAction.incident_id == incident_id)
    return list(session.scalars(q.order_by(RemediationAction.created_at)))


def roadmap(session: Session, actor: User, incident_id: uuid.UUID | None = None, at: dt.datetime | None = None) -> dict:
    at = at or now()
    rows = [_row(a, at) for a in list_actions(session, actor, incident_id) if a.status not in (RStatus.CLOSED.value,)]
    far = dt.datetime.max.replace(tzinfo=dt.timezone.utc)
    def key(r): return (aware(r["due_at"]) if r["due_at"] else far, r["complexity"] if r["complexity"] is not None else 9)
    tiers = {p.name.lower(): sorted([r for r in rows if r["priority"] == int(p)], key=key) for p in Priority}
    return {"as_of": at.isoformat(), **tiers,
            "overdue": [r for r in rows if r["overdue"]],
            "blocked": [r for r in rows if r["status"] == RStatus.BLOCKED.value],
            "unowned": [r for r in rows if not r["owner_id"] and r["status"] not in RESOLVED]}


def metrics(session: Session, actor: User, at: dt.datetime | None = None) -> dict:
    """Computed only from persisted rows. `includes_synthetic` is true if any counted incident is synthetic."""
    at = at or now()
    acts = list_actions(session, actor)
    synthetic = {i for i in session.scalars(select(Incident.id).where(
        Incident.org_id == actor.org_id, Incident.is_synthetic.is_(True)))}
    by_p, by_s = {}, {}
    for a in acts:
        by_p[Priority(a.priority).name.lower()] = by_p.get(Priority(a.priority).name.lower(), 0) + 1
        by_s[a.status] = by_s.get(a.status, 0) + 1
    done = [a for a in acts if a.status in (RStatus.VERIFIED.value, RStatus.CLOSED.value)]
    spans = [(aware(a.verified_at) - aware(a.created_at)).total_seconds() for a in done if a.verified_at]
    countable = [a for a in acts if a.status != RStatus.RISK_ACCEPTED.value]
    return {
        "total": len(acts), "by_priority": by_p, "by_status": by_s,
        "overdue": sum(_is_overdue(a, at) for a in acts), "blocked": by_s.get("blocked", 0),
        "implemented_unverified": by_s.get("implemented", 0) + by_s.get("pending_verification", 0),
        "verified_or_closed": len(done),
        "avg_seconds_to_verified": (sum(spans) / len(spans)) if spans else None,
        "completion_rate": (len(done) / len(countable)) if countable else None,
        "includes_synthetic": any(a.incident_id in synthetic for a in acts),
    }
