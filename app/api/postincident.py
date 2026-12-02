from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import hunting, inspection, rca
from app import services as svc
from app.api.main import _call, current_user
from app.db import get_session
from app.models import HuntSession, Inspection, RootCauseAnalysis, User

router = APIRouter()


def _i(i: Inspection) -> dict:
    return {"id": str(i.id), "incident_id": str(i.incident_id), "category": i.category, "owner_id": str(i.owner_id),
            "scope": i.scope, "status": i.status, "checks": i.checks, "evidence_reviewed": i.evidence_reviewed,
            "confirmed_findings": i.confirmed_findings, "unresolved_hypotheses": i.unresolved_hypotheses,
            "residual_risks": i.residual_risks, "failed_checks": i.failed_checks,
            "recommended_actions": i.recommended_actions, "verification_status": i.verification_status,
            "data_exposure": i.data_exposure, "incomplete_justification": i.incomplete_justification,
            "created_at": i.created_at, "ran_at": i.ran_at, "completed_at": i.completed_at}


def _h(h: HuntSession) -> dict:
    return {"id": str(h.id), "incident_id": str(h.incident_id), "indicators": h.indicators,
            "window_start": h.window_start, "window_end": h.window_end, "expected_sources": h.expected_sources,
            "status": h.status, "assessment": h.assessment, "results": h.results,
            "coverage_limitations": h.coverage_limitations, "confirmed_by": str(h.confirmed_by) if h.confirmed_by else None}


def _r(r: RootCauseAnalysis) -> dict:
    return {"id": str(r.id), "incident_id": str(r.incident_id), "version": r.version, "status": r.status,
            "supersedes_id": str(r.supersedes_id) if r.supersedes_id else None, "author_id": str(r.author_id),
            "reviewed_by": str(r.reviewed_by) if r.reviewed_by else None,
            "approved_by": str(r.approved_by) if r.approved_by else None, "summary": r.summary, "causes": r.causes,
            "five_whys": r.five_whys, "attack_chain": r.attack_chain, "root_cause_status": r.root_cause_status}


class InspectionIn(BaseModel):
    category: str
    owner_id: uuid.UUID
    checks: list[str] | None = None


class JustifyIn(BaseModel):
    justification: str


class ExposureIn(BaseModel):
    value: str
    evidence_ids: list[uuid.UUID]


class HuntIn(BaseModel):
    indicators: list[dict]
    window_start: dt.datetime
    window_end: dt.datetime
    expected_sources: list[str] = []


class ConfirmIn(BaseModel):
    evidence_ids: list[uuid.UUID]
    rationale: str


class RcaIn(BaseModel):
    summary: str = ""


class RcaContentIn(BaseModel):
    causes: list[dict]
    five_whys: list[dict] = []
    attack_chain: list[dict] = []
    summary: str | None = None


@router.post("/incidents/{iid}/inspections", status_code=201)
def create_inspection(iid: uuid.UUID, b: InspectionIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _i(_call(inspection.create_inspection, s, u, iid, b.category, b.owner_id, b.checks))


@router.get("/incidents/{iid}/inspections")
def list_inspections(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    return [_i(i) for i in s.scalars(select(Inspection).where(Inspection.incident_id == iid, Inspection.org_id == u.org_id))]


@router.post("/inspections/{xid}/run")
def run_inspection(xid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _i(_call(inspection.run_inspection, s, u, xid))


@router.post("/inspections/{xid}/complete")
def complete_inspection(xid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _i(_call(inspection.complete_inspection, s, u, xid))


@router.post("/inspections/{xid}/incomplete")
def incomplete(xid: uuid.UUID, b: JustifyIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _i(_call(inspection.mark_incomplete, s, u, xid, b.justification))


@router.post("/inspections/{xid}/data-exposure")
def exposure(xid: uuid.UUID, b: ExposureIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _i(_call(inspection.set_data_exposure, s, u, xid, b.value, b.evidence_ids))


@router.post("/inspections/{xid}/remediation", status_code=201)
def inspection_actions(xid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return [{"id": str(a.id), "title": a.title, "category": a.category, "priority": a.priority}
            for a in _call(inspection.actions_from_inspection, s, u, xid)]


@router.post("/incidents/{iid}/hunts", status_code=201)
def create_hunt(iid: uuid.UUID, b: HuntIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _h(_call(hunting.create_hunt, s, u, iid, b.indicators, b.window_start, b.window_end, b.expected_sources))


@router.get("/incidents/{iid}/hunts")
def list_hunts(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    return [_h(h) for h in s.scalars(select(HuntSession).where(HuntSession.incident_id == iid, HuntSession.org_id == u.org_id))]


@router.post("/hunts/{hid}/run")
def run_hunt(hid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _h(_call(hunting.run_hunt, s, u, hid))


@router.post("/hunts/{hid}/confirm")
def confirm_hunt(hid: uuid.UUID, b: ConfirmIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _h(_call(hunting.confirm_continued_compromise, s, u, hid, b.evidence_ids, b.rationale))


@router.post("/incidents/{iid}/rca", status_code=201)
def create_rca(iid: uuid.UUID, b: RcaIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(rca.create_rca, s, u, iid, b.summary))


@router.get("/incidents/{iid}/rca")
def list_rca(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    rows = s.scalars(select(RootCauseAnalysis).where(RootCauseAnalysis.incident_id == iid,
                                                     RootCauseAnalysis.org_id == u.org_id).order_by(RootCauseAnalysis.version))
    return [_r(r) for r in rows]


@router.post("/rca/{rid}/content")
def rca_content(rid: uuid.UUID, b: RcaContentIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(rca.set_content, s, u, rid, causes=b.causes, five_whys=b.five_whys, attack_chain=b.attack_chain,
                    summary=b.summary))


@router.post("/rca/{rid}/review")
def rca_review(rid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(rca.review, s, u, rid))


@router.post("/rca/{rid}/approve")
def rca_approve(rid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(rca.approve, s, u, rid))


@router.post("/rca/{rid}/revise", status_code=201)
def rca_revise(rid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(rca.revise, s, u, rid))


@router.get("/incidents/{iid}/attack-timeline")
def attack_timeline(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(rca.attack_timeline, s, u, iid)
