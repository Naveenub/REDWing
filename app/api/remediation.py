from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import remediation as rem
from app.api.main import _call, current_user
from app.db import get_session
from app.domain.remediation_rules import Category, Factors, Priority, RStatus
from app.models import RemediationAction, User

router = APIRouter()


def _a(a: RemediationAction) -> dict:
    return {"id": str(a.id), "incident_id": str(a.incident_id), "finding_id": str(a.finding_id) if a.finding_id else None,
            "title": a.title, "description": a.description, "category": a.category, "status": a.status,
            "priority": a.priority, "priority_provisional": a.priority_provisional, "score": a.score,
            "owner_id": str(a.owner_id) if a.owner_id else None, "approver_id": str(a.approver_id) if a.approver_id else None,
            "responsible_team": a.responsible_team, "due_at": a.due_at, "dependencies": a.dependencies,
            "implementation_plan": a.implementation_plan, "acceptance_criteria": a.acceptance_criteria,
            "verification_procedure": a.verification_procedure, "completion_evidence": a.completion_evidence,
            "verified_at": a.verified_at, "closure_approved_by": str(a.closure_approved_by) if a.closure_approved_by else None,
            "auto_generated": a.auto_generated, "escalations": a.escalation_count}


class CreateIn(BaseModel):
    title: str
    description: str
    category: Category
    business_justification: str
    finding_id: uuid.UUID | None = None
    evidence_ids: list[uuid.UUID] = []
    owner_id: uuid.UUID | None = None
    responsible_team: str = ""
    approver_id: uuid.UUID | None = None
    due_at: dt.datetime | None = None
    implementation_plan: str = ""
    acceptance_criteria: str = ""
    verification_procedure: str = ""
    factors: Factors | None = None


class AssignIn(BaseModel):
    owner_id: uuid.UUID
    due_at: dt.datetime | None = None
    responsible_team: str | None = None
    approver_id: uuid.UUID | None = None


class PlanIn(BaseModel):
    implementation_plan: str | None = None
    acceptance_criteria: str | None = None
    verification_procedure: str | None = None
    due_at: dt.datetime | None = None


class TransitionIn(BaseModel):
    to: RStatus
    reason: str = ""


class PlanDecisionIn(BaseModel):
    approve: bool = True
    comment: str = ""


class ImplementIn(BaseModel):
    completion_evidence: list[dict]


class VerifyIn(BaseModel):
    checks: list[dict]


class TextIn(BaseModel):
    comment: str = ""


class DepsIn(BaseModel):
    dependency_ids: list[uuid.UUID]


class RiskIn(BaseModel):
    risk_owner_id: uuid.UUID
    justification: str
    compensating_controls: list[str]
    review_at: dt.datetime


@router.post("/incidents/{iid}/remediation/generate", status_code=201)
def generate(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return [_a(a) for a in _call(rem.generate_from_findings, s, u, iid)]


@router.post("/incidents/{iid}/remediation", status_code=201)
def create(iid: uuid.UUID, b: CreateIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.create_action, s, u, iid, **b.model_dump()))


@router.get("/incidents/{iid}/remediation")
def list_for_incident(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return [_a(a) for a in _call(rem.list_actions, s, u, iid)]


@router.get("/remediation/roadmap")
def roadmap(incident_id: uuid.UUID | None = None, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(rem.roadmap, s, u, incident_id)


@router.get("/remediation/metrics")
def metrics(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(rem.metrics, s, u)


@router.post("/remediation/sweep-risk-acceptances")
def sweep(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return {"reopened": [str(i) for i in _call(rem.sweep_risk_acceptances, s, u)]}


@router.post("/remediation/escalate-overdue")
def escalate(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return {"escalated": [str(i) for i in _call(rem.escalate_overdue, s, u)]}


@router.post("/remediation/{aid}/priority")
def priority(aid: uuid.UUID, b: Factors, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.assess_priority, s, u, aid, b))


@router.post("/remediation/{aid}/assign")
def assign(aid: uuid.UUID, b: AssignIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.assign, s, u, aid, b.owner_id, b.due_at, b.responsible_team, b.approver_id))


@router.post("/remediation/{aid}/plan")
def plan(aid: uuid.UUID, b: PlanIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.update_plan, s, u, aid, **b.model_dump()))


@router.post("/remediation/{aid}/transition")
def transition(aid: uuid.UUID, b: TransitionIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.transition, s, u, aid, b.to, b.reason))


@router.post("/remediation/{aid}/plan-decision")
def plan_decision(aid: uuid.UUID, b: PlanDecisionIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.approve_plan, s, u, aid, b.approve, b.comment))


@router.post("/remediation/{aid}/implement")
def implement(aid: uuid.UUID, b: ImplementIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.mark_implemented, s, u, aid, b.completion_evidence))


@router.post("/remediation/{aid}/verify")
def verify(aid: uuid.UUID, b: VerifyIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.record_verification, s, u, aid, b.checks))


@router.post("/remediation/{aid}/close")
def close(aid: uuid.UUID, b: TextIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.close_action, s, u, aid, b.comment))


@router.post("/remediation/{aid}/reopen")
def reopen(aid: uuid.UUID, b: TextIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.reopen, s, u, aid, b.comment))


@router.post("/remediation/{aid}/dependencies")
def deps(aid: uuid.UUID, b: DepsIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.set_dependencies, s, u, aid, b.dependency_ids))


@router.post("/remediation/{aid}/risk-acceptance")
def risk(aid: uuid.UUID, b: RiskIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _a(_call(rem.accept_risk, s, u, aid, **b.model_dump()))
