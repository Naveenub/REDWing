"""Read endpoints the web UI needs. No new authority: same tenant filtering and permissions as the rest of the API."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import services as svc
from app.api.main import _call, current_user
from app.db import get_session
from app.domain.authz import required_approvals
from app.domain.enums import ActionLevel
from app.models import ActionRequest, ApprovalRecord, IncidentTransition, User

router = APIRouter()


def _action(a: ActionRequest, approvals: list[ApprovalRecord]) -> dict:
    return {"id": str(a.id), "incident_id": str(a.incident_id), "kind": a.kind, "level": a.level, "status": a.status,
            "params": a.params, "rationale": a.rationale, "requested_by": str(a.requested_by), "expires_at": a.expires_at,
            "executed_at": a.executed_at, "execution_result": a.execution_result,
            "required_approvals": required_approvals(ActionLevel(a.level)),
            "approvals": [{"approver_id": str(p.approver_id), "approved": p.approved, "comment": p.comment, "at": p.at} for p in approvals]}


def _with_approvals(s: Session, org, rows: list[ActionRequest]) -> list[dict]:
    ids = [a.id for a in rows]
    by: dict = {}
    if ids:
        for p in s.scalars(select(ApprovalRecord).where(ApprovalRecord.org_id == org, ApprovalRecord.action_id.in_(ids)).order_by(ApprovalRecord.at)):
            by.setdefault(p.action_id, []).append(p)
    return [_action(a, by.get(a.id, [])) for a in rows]


@router.get("/me")
def me(u: User = Depends(current_user)):
    return {"id": str(u.id), "email": u.email, "role": u.role, "org_id": str(u.org_id)}


@router.get("/users")
def users(u: User = Depends(current_user), s: Session = Depends(get_session)):
    rows = s.scalars(select(User).where(User.org_id == u.org_id).order_by(User.email))
    return [{"id": str(x.id), "email": x.email, "role": x.role} for x in rows]


@router.get("/incidents/{iid}/actions")
def incident_actions(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    rows = list(s.scalars(select(ActionRequest).where(ActionRequest.incident_id == iid, ActionRequest.org_id == u.org_id)
                          .order_by(ActionRequest.created_at)))
    return _with_approvals(s, u.org_id, rows)


@router.get("/actions")
def org_actions(status: str | None = Query(default=None), u: User = Depends(current_user), s: Session = Depends(get_session)):
    q = select(ActionRequest).where(ActionRequest.org_id == u.org_id)
    if status:
        q = q.where(ActionRequest.status == status)
    return _with_approvals(s, u.org_id, list(s.scalars(q.order_by(ActionRequest.created_at))))


@router.get("/incidents/{iid}/transitions")
def transitions(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    rows = s.scalars(select(IncidentTransition).where(IncidentTransition.incident_id == iid, IncidentTransition.org_id == u.org_id)
                     .order_by(IncidentTransition.at))
    return [{"id": str(t.id), "from_stage": t.from_stage, "to_stage": t.to_stage, "actor_id": str(t.actor_id), "reason": t.reason, "at": t.at} for t in rows]
