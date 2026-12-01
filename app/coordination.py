"""Workstreams, tasks, decisions, handoffs. Every owner is a human; agents hold no write permission here."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain import audit
from app.domain.enums import ActionStatus, FindingKind, Role, Stage
from app.models import (
    ActionRequest, Decision, Evidence, Finding, Handoff, Incident, Task, User, Workstream, now,
)
from app.services import Conflict, Forbidden, Invalid, NotFound, _deny, _require, get_incident

HUMAN_OWNER_ROLES = {Role.ANALYST, Role.COMMANDER, Role.APPROVER, Role.ADMIN}
TASK_FLOW = {
    "open": {"in_progress", "blocked"},
    "in_progress": {"done", "blocked"},
    "blocked": {"in_progress"},
    "done": {"open"},  # reopen: commander/admin only
}


def _human_owner(session: Session, actor: User, owner_id: uuid.UUID) -> User:
    u = session.scalars(select(User).where(User.id == owner_id, User.org_id == actor.org_id)).first()
    if not u or Role(u.role) not in HUMAN_OWNER_ROLES:
        raise Invalid("owner must be a human user (not an agent or viewer) in this organization")
    return u


def create_workstream(session: Session, actor: User, incident_id: uuid.UUID, name: str, objective: str,
                      owner_id: uuid.UUID) -> Workstream:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "workstream.create", "incident", inc.id)
    _human_owner(session, actor, owner_id)
    ws = Workstream(org_id=actor.org_id, incident_id=inc.id, name=name, objective=objective,
                    owner_id=owner_id, created_by=actor.id)
    session.add(ws)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "workstream.created", "workstream", ws.id,
                 {"name": name, "owner": str(owner_id)})
    session.commit()
    return ws


def create_task(session: Session, actor: User, workstream_id: uuid.UUID, title: str, owner_id: uuid.UUID,
                description: str = "", due_at: dt.datetime | None = None) -> Task:
    ws = session.scalars(select(Workstream).where(Workstream.id == workstream_id,
                                                  Workstream.org_id == actor.org_id)).first()
    if not ws:
        raise NotFound("workstream not found")
    _require(session, actor, "task.create", "workstream", ws.id)
    _human_owner(session, actor, owner_id)
    if Role(actor.role) == Role.ANALYST and owner_id != actor.id:
        _deny(session, actor, "task.create", "workstream", ws.id, "analysts may only create tasks they own")
    t = Task(org_id=actor.org_id, incident_id=ws.incident_id, workstream_id=ws.id, title=title,
             description=description, owner_id=owner_id, due_at=due_at, created_by=actor.id)
    session.add(t)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "task.created", "task", t.id,
                 {"title": title, "owner": str(owner_id), "workstream": str(ws.id)})
    session.commit()
    return t


def update_task_status(session: Session, actor: User, task_id: uuid.UUID, status: str, reason: str = "") -> Task:
    t = session.scalars(select(Task).where(Task.id == task_id, Task.org_id == actor.org_id)).first()
    if not t:
        raise NotFound("task not found")
    _require(session, actor, "task.update", "task", t.id)
    privileged = Role(actor.role) in (Role.COMMANDER, Role.ADMIN)
    if actor.id != t.owner_id and not privileged:
        _deny(session, actor, "task.update", "task", t.id, "only the task owner, commander or admin may update")
    if status not in TASK_FLOW.get(t.status, set()):
        raise Conflict(f"invalid task transition {t.status} -> {status}")
    if t.status == "done" and not privileged:
        _deny(session, actor, "task.reopen", "task", t.id, "only commander/admin may reopen a done task")
    if status == "blocked" and not reason.strip():
        raise Invalid("blocking a task requires a reason")
    prev = t.status
    t.status, t.blocked_reason = status, (reason if status == "blocked" else "")
    audit.record(session, actor.org_id, actor.id, "task.status", "task", t.id,
                 {"from": prev, "to": status, "reason": reason})
    session.commit()
    return t


def record_decision(session: Session, actor: User, incident_id: uuid.UUID, title: str, chosen_option: str,
                    rationale: str, options_considered: list[str] | None = None,
                    evidence_ids: list[uuid.UUID] | None = None) -> Decision:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "decision.record", "incident", inc.id)
    ids = list(set(evidence_ids or []))
    if ids:
        found = session.scalars(select(Evidence.id).where(
            Evidence.id.in_(ids), Evidence.incident_id == inc.id, Evidence.org_id == actor.org_id)).all()
        if len(found) != len(ids):
            raise Invalid("decision references evidence that does not exist in this incident")
    if not rationale.strip():
        raise Invalid("a decision requires a rationale")
    d = Decision(org_id=actor.org_id, incident_id=inc.id, title=title, chosen_option=chosen_option,
                 options_considered=options_considered or [], rationale=rationale,
                 evidence_ids=[str(i) for i in ids], decided_by=actor.id)
    session.add(d)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "decision.recorded", "decision", d.id,
                 {"title": title, "chosen": chosen_option})
    session.commit()
    return d


# ---------------------------------------------------------------- handoffs
NOT_RECORDED = ["outstanding_risks", "next_milestones", "next_stakeholder_update", "escalation_contacts"]


def build_snapshot(session: Session, inc: Incident) -> dict:
    """Built only from persisted records. Fields the platform does not model yet are listed in not_recorded."""
    org = inc.org_id
    findings = session.scalars(select(Finding).where(Finding.incident_id == inc.id, Finding.org_id == org)).all()
    streams = session.scalars(select(Workstream).where(Workstream.incident_id == inc.id,
                                                       Workstream.org_id == org)).all()
    tasks = session.scalars(select(Task).where(Task.incident_id == inc.id, Task.org_id == org)).all()
    acts = session.scalars(select(ActionRequest).where(ActionRequest.incident_id == inc.id,
                                                       ActionRequest.org_id == org)).all()
    def fd(f): return {"id": str(f.id), "statement": f.statement, "evidence_ids": f.evidence_ids,
                       "unknowns": f.unknowns}
    return {
        "incident_id": str(inc.id), "severity": inc.severity, "stage": inc.stage,
        "confirmed_findings": [fd(f) for f in findings if f.kind in ("confirmed", "corroborated")],
        "unresolved_hypotheses": [fd(f) for f in findings if f.kind in ("hypothesis", "unknown", "contradictory")],
        "active_workstreams": [{"id": str(w.id), "name": w.name, "owner": str(w.owner_id)}
                               for w in streams if w.status == "open"],
        "open_tasks": [{"id": str(t.id), "title": t.title, "owner": str(t.owner_id), "status": t.status}
                       for t in tasks if t.status != "done"],
        "completed_actions": [{"id": str(a.id), "kind": a.kind, "simulated": a.execution_result.get("simulated")}
                              for a in acts if a.status == ActionStatus.EXECUTED.value],
        "pending_approvals": [{"id": str(a.id), "kind": a.kind, "level": a.level}
                              for a in acts if a.status == ActionStatus.PENDING_APPROVAL.value],
        "containment_status": {"stage": inc.stage,
                               "approved_or_executed": sum(a.status in ("approved", "executed") for a in acts)},
        "recovery_status": inc.stage if inc.stage in ("eradication", "recovery", "validation") else "not_started",
        "not_recorded": NOT_RECORDED,
    }


def initiate_handoff(session: Session, actor: User, incident_id: uuid.UUID, to_commander_id: uuid.UUID,
                     note: str = "") -> Handoff:
    inc = get_incident(session, actor, incident_id)
    _require(session, actor, "handoff.initiate", "incident", inc.id)
    if not inc.commander_id:
        raise Conflict("incident has no commander to hand off from")
    if Role(actor.role) != Role.ADMIN and actor.id != inc.commander_id:
        _deny(session, actor, "handoff.initiate", "incident", inc.id, "only the current commander may initiate a handoff")
    if Stage(inc.stage) in (Stage.CLOSED, Stage.DISMISSED):
        raise Conflict("cannot hand off a closed or dismissed incident")
    target = session.scalars(select(User).where(User.id == to_commander_id, User.org_id == actor.org_id)).first()
    if not target or Role(target.role) not in (Role.COMMANDER, Role.ADMIN) or target.id == inc.commander_id:
        raise Invalid("incoming commander must be a different incident_commander in this organization")
    if session.scalars(select(Handoff).where(Handoff.incident_id == inc.id, Handoff.org_id == actor.org_id,
                                             Handoff.status == "pending")).first():
        raise Conflict("a handoff is already pending for this incident")
    h = Handoff(org_id=actor.org_id, incident_id=inc.id, from_commander_id=inc.commander_id,
                to_commander_id=target.id, snapshot=build_snapshot(session, inc), note=note)
    session.add(h)
    session.flush()
    audit.record(session, actor.org_id, actor.id, "handoff.initiated", "handoff", h.id,
                 {"from": str(h.from_commander_id), "to": str(target.id)})
    session.commit()
    return h


def _get_handoff(session: Session, actor: User, handoff_id: uuid.UUID) -> Handoff:
    h = session.scalars(select(Handoff).where(Handoff.id == handoff_id, Handoff.org_id == actor.org_id)).first()
    if not h:
        raise NotFound("handoff not found")
    return h


def acknowledge_handoff(session: Session, actor: User, handoff_id: uuid.UUID, comment: str = "") -> Handoff:
    h = _get_handoff(session, actor, handoff_id)
    _require(session, actor, "handoff.acknowledge", "handoff", h.id)
    if actor.id != h.to_commander_id:
        _deny(session, actor, "handoff.acknowledge", "handoff", h.id, "only the named incoming commander may acknowledge")
    if h.status != "pending":
        raise Conflict(f"handoff is {h.status}")
    inc = get_incident(session, actor, h.incident_id)
    if inc.commander_id != h.from_commander_id:
        raise Conflict("command changed since handoff was initiated; initiate a new handoff")
    inc.commander_id = h.to_commander_id
    h.status, h.resolved_at, h.resolution_comment = "acknowledged", now(), comment
    audit.record(session, actor.org_id, actor.id, "handoff.acknowledged", "handoff", h.id,
                 {"new_commander": str(actor.id), "comment": comment})
    session.commit()
    return h


def cancel_handoff(session: Session, actor: User, handoff_id: uuid.UUID, comment: str = "") -> Handoff:
    h = _get_handoff(session, actor, handoff_id)
    if actor.id != h.from_commander_id and Role(actor.role) != Role.ADMIN:
        _deny(session, actor, "handoff.cancel", "handoff", h.id, "only the initiating commander or admin may cancel")
    if h.status != "pending":
        raise Conflict(f"handoff is {h.status}")
    h.status, h.resolved_at, h.resolution_comment = "cancelled", now(), comment
    audit.record(session, actor.org_id, actor.id, "handoff.cancelled", "handoff", h.id, {"comment": comment})
    session.commit()
    return h
