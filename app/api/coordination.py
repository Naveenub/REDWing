from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import coordination as co
from app.agents.backends import DeterministicBackend
from app.agents.orchestrator import Orchestrator
from app.api.main import _call, current_user
from app.db import get_session
from app.domain.enums import Role
from app.models import Decision, Handoff, Task, User, Workstream
from app import services as svc

router = APIRouter()


class WorkstreamIn(BaseModel):
    name: str
    objective: str
    owner_id: uuid.UUID


class TaskIn(BaseModel):
    title: str
    owner_id: uuid.UUID
    description: str = ""
    due_at: dt.datetime | None = None


class TaskStatusIn(BaseModel):
    status: str
    reason: str = ""


class DecisionIn(BaseModel):
    title: str
    chosen_option: str
    rationale: str
    options_considered: list[str] = []
    evidence_ids: list[uuid.UUID] = []


class HandoffIn(BaseModel):
    to_commander_id: uuid.UUID
    note: str = ""


class CommentIn(BaseModel):
    comment: str = ""


def _ws(w: Workstream): return {"id": str(w.id), "name": w.name, "objective": w.objective,
                                "owner_id": str(w.owner_id), "status": w.status}
def _task(t: Task): return {"id": str(t.id), "workstream_id": str(t.workstream_id), "title": t.title,
                            "owner_id": str(t.owner_id), "status": t.status, "blocked_reason": t.blocked_reason}
def _dec(d: Decision): return {"id": str(d.id), "title": d.title, "chosen_option": d.chosen_option,
                               "rationale": d.rationale, "decided_by": str(d.decided_by)}
def _ho(h: Handoff): return {"id": str(h.id), "status": h.status, "from": str(h.from_commander_id),
                             "to": str(h.to_commander_id), "snapshot": h.snapshot, "note": h.note}


@router.post("/incidents/{iid}/workstreams", status_code=201)
def create_ws(iid: uuid.UUID, b: WorkstreamIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _ws(_call(co.create_workstream, s, u, iid, b.name, b.objective, b.owner_id))


@router.get("/incidents/{iid}/workstreams")
def list_ws(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    return [_ws(w) for w in s.scalars(select(Workstream).where(Workstream.incident_id == iid,
                                                               Workstream.org_id == u.org_id))]


@router.post("/workstreams/{wid}/tasks", status_code=201)
def create_task(wid: uuid.UUID, b: TaskIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _task(_call(co.create_task, s, u, wid, b.title, b.owner_id, b.description, b.due_at))


@router.get("/incidents/{iid}/tasks")
def list_tasks(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    return [_task(t) for t in s.scalars(select(Task).where(Task.incident_id == iid, Task.org_id == u.org_id))]


@router.post("/tasks/{tid}/status")
def task_status(tid: uuid.UUID, b: TaskStatusIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _task(_call(co.update_task_status, s, u, tid, b.status, b.reason))


@router.post("/incidents/{iid}/decisions", status_code=201)
def decide(iid: uuid.UUID, b: DecisionIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _dec(_call(co.record_decision, s, u, iid, b.title, b.chosen_option, b.rationale,
                      b.options_considered, b.evidence_ids))


@router.get("/incidents/{iid}/decisions")
def list_decisions(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    return [_dec(d) for d in s.scalars(select(Decision).where(Decision.incident_id == iid,
                                                              Decision.org_id == u.org_id).order_by(Decision.at))]


@router.post("/incidents/{iid}/handoffs", status_code=201)
def start_handoff(iid: uuid.UUID, b: HandoffIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _ho(_call(co.initiate_handoff, s, u, iid, b.to_commander_id, b.note))


@router.get("/incidents/{iid}/handoffs")
def list_handoffs(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    return [_ho(h) for h in s.scalars(select(Handoff).where(Handoff.incident_id == iid,
                                                            Handoff.org_id == u.org_id).order_by(Handoff.created_at))]


@router.post("/handoffs/{hid}/acknowledge")
def ack(hid: uuid.UUID, b: CommentIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _ho(_call(co.acknowledge_handoff, s, u, hid, b.comment))


@router.post("/handoffs/{hid}/cancel")
def cancel(hid: uuid.UUID, b: CommentIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _ho(_call(co.cancel_handoff, s, u, hid, b.comment))


@router.post("/incidents/{iid}/agent-runs", status_code=201)
def agent_run(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    """Runs the SIMULATED deterministic backend (no LLM is called in this release)."""
    _call(svc.get_incident, s, u, iid)  # tenant check first: foreign incidents are always 404
    agent = s.scalars(select(User).where(User.org_id == u.org_id, User.role == Role.AGENT.value)).first()
    if not agent:
        raise HTTPException(409, "organization has no agent identity")
    r = _call(Orchestrator(s, DeterministicBackend()).run, u, agent, iid)
    return {"run_id": str(r.run_id), "status": r.status, "reason": r.reason, "steps": r.steps,
            "backend": "deterministic-simulated", "findings_committed": r.findings_committed,
            "actions_requested": r.actions_requested, "recommendations": r.recommendations,
            "rejected": r.rejected, "injection_flags": r.injection_flags}
