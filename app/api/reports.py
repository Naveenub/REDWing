from __future__ import annotations

import datetime as dt
import json
import uuid

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import analytics, lessons, reporting
from app import services as svc
from app.api.main import _call, current_user
from app.db import get_session
from app.domain.remediation_rules import Priority
from app.models import Improvement, Lesson, Report, User

router = APIRouter()


def _r(r: Report) -> dict:
    return {"id": str(r.id), "incident_id": str(r.incident_id), "type": r.type, "version": r.version, "status": r.status,
            "supersedes_id": str(r.supersedes_id) if r.supersedes_id else None, "author_id": str(r.author_id),
            "reviewed_by": str(r.reviewed_by) if r.reviewed_by else None, "approved_by": str(r.approved_by) if r.approved_by else None,
            "synthetic": r.synthetic, "generated_at": r.generated_at, "missing_information": r.missing_information,
            "content": r.content}


def _l(l: Lesson) -> dict:
    return {"id": str(l.id), "aspect": l.aspect, "verdict": l.verdict, "observation": l.observation, "evidence_ids": l.evidence_ids}


def _i(i: Improvement) -> dict:
    return {"id": str(i.id), "incident_id": str(i.incident_id), "type": i.type, "title": i.title, "theme": i.theme,
            "owner_id": str(i.owner_id), "priority": i.priority, "target_date": i.target_date, "status": i.status,
            "source_refs": i.source_refs, "lesson_id": str(i.lesson_id) if i.lesson_id else None}


class ReportIn(BaseModel):
    type: str


class NoteIn(BaseModel):
    section: str
    text: str
    basis: str
    evidence_ids: list[uuid.UUID] = []


class LessonIn(BaseModel):
    aspect: str
    verdict: str
    observation: str
    evidence_ids: list[uuid.UUID] = []


class ImprovementIn(BaseModel):
    type: str
    title: str
    description: str
    owner_id: uuid.UUID
    priority: Priority
    target_date: dt.datetime
    theme: str
    lesson_id: uuid.UUID | None = None
    source_refs: dict = {}


class StatusIn(BaseModel):
    status: str
    note: str = ""


@router.post("/incidents/{iid}/reports", status_code=201)
def generate(iid: uuid.UUID, b: ReportIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(reporting.generate_report, s, u, iid, b.type))


@router.get("/incidents/{iid}/reports")
def list_reports(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return [{k: v for k, v in _r(r).items() if k != "content"} for r in _call(reporting.list_reports, s, u, iid)]


@router.get("/reports/{rid}")
def get_report(rid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(reporting.get_report, s, u, rid))


@router.post("/reports/{rid}/notes")
def note(rid: uuid.UUID, b: NoteIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(reporting.add_note, s, u, rid, b.section, b.text, b.basis, b.evidence_ids))


@router.post("/reports/{rid}/review")
def review(rid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(reporting.review_report, s, u, rid))


@router.post("/reports/{rid}/approve")
def approve(rid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _r(_call(reporting.approve_report, s, u, rid))


@router.get("/reports/{rid}/export")
def export(rid: uuid.UUID, format: str = Query("json", pattern="^(json|md|pdf)$"), u: User = Depends(current_user),
           s: Session = Depends(get_session)):
    if format == "md":
        return PlainTextResponse(_call(reporting.export_markdown, s, u, rid), media_type="text/markdown")
    if format == "pdf":
        return Response(_call(reporting.export_pdf, s, u, rid), media_type="application/pdf")
    return Response(json.dumps(_call(reporting.export_json, s, u, rid), default=str), media_type="application/json")


@router.get("/remediation/register.csv")
def register(incident_id: uuid.UUID | None = None, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return PlainTextResponse(_call(reporting.action_register_csv, s, u, incident_id), media_type="text/csv")


@router.post("/incidents/{iid}/lessons", status_code=201)
def lesson(iid: uuid.UUID, b: LessonIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _l(_call(lessons.record_lesson, s, u, iid, b.aspect, b.verdict, b.observation, b.evidence_ids))


@router.get("/incidents/{iid}/lessons")
def list_lessons(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    return [_l(l) for l in s.scalars(select(Lesson).where(Lesson.incident_id == iid, Lesson.org_id == u.org_id))]


@router.get("/incidents/{iid}/improvements/suggestions")
def suggestions(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(lessons.suggest_improvements, s, u, iid)


@router.post("/incidents/{iid}/improvements", status_code=201)
def improvement(iid: uuid.UUID, b: ImprovementIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _i(_call(lessons.create_improvement, s, u, iid, **b.model_dump()))


@router.get("/incidents/{iid}/improvements")
def list_improvements(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    return [_i(i) for i in s.scalars(select(Improvement).where(Improvement.incident_id == iid, Improvement.org_id == u.org_id))]


@router.post("/improvements/{xid}/status")
def improvement_status(xid: uuid.UUID, b: StatusIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _i(_call(lessons.update_improvement_status, s, u, xid, b.status, b.note))


@router.get("/improvements/recurring")
def recurring(min_incidents: int = 2, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(lessons.recurring_themes, s, u, min_incidents)


@router.get("/analytics/post-incident")
def post_incident(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(analytics.post_incident_analytics, s, u)
