from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.main import _call, current_user
from app.db import get_session
from app.detection import service as ds
from app.models import CoverageTarget, DetectionTest, TelemetrySource, TestRun, User

router = APIRouter(prefix="/detection")


class TelemetryIn(BaseModel):
    name: str
    domain: str
    status: str
    notes: str = ""


class RuleIn(BaseModel):
    name: str
    format: str
    domain: str
    content: str
    metadata: dict = {}
    owner_id: uuid.UUID | None = None


class VersionIn(BaseModel):
    content: str
    metadata: dict | None = None
    change_note: str = ""


class RetireIn(BaseModel):
    reason: str


class TestIn(BaseModel):
    name: str
    kind: str
    event: dict


class RunIn(BaseModel):
    version: int | None = None


class FeedbackIn(BaseModel):
    disposition: str
    alert_ref: str
    reason: str = ""
    incident_id: uuid.UUID | None = None
    version: int | None = None


class TargetIn(BaseModel):
    domain: str
    technique: str
    priority: int = 3
    rationale: str = ""


class MissedIn(BaseModel):
    description: str
    telemetry_available: bool
    technique: str | None = None
    domain: str | None = None
    evidence_ids: list[uuid.UUID] = []


def _run(r: TestRun) -> dict:
    return {"id": str(r.id), "version": r.version, "passed": r.passed, "results": r.results, "regressions": r.regressions}


@router.get("/telemetry")
def telemetry(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(ds.list_telemetry, s, u)


@router.post("/telemetry", status_code=201)
def upsert_telemetry(b: TelemetryIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    t: TelemetrySource = _call(ds.upsert_telemetry, s, u, b.name, b.domain, b.status, b.notes)
    return {"id": str(t.id), "name": t.name, "domain": t.domain, "status": t.status}


@router.get("/rules")
def rules(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(ds.inventory, s, u)


@router.post("/rules", status_code=201)
def create_rule(b: RuleIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    rule, _ = _call(ds.create_rule, s, u, b.name, b.format, b.domain, b.content, b.metadata, b.owner_id)
    return _call(ds.rule_detail, s, u, rule.id)


@router.get("/rules/{rid}")
def rule(rid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(ds.rule_detail, s, u, rid)


@router.post("/rules/{rid}/versions", status_code=201)
def version(rid: uuid.UUID, b: VersionIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(ds.add_version, s, u, rid, b.content, b.metadata, b.change_note)
    return _call(ds.rule_detail, s, u, rid)


@router.post("/rules/{rid}/retire")
def retire(rid: uuid.UUID, b: RetireIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(ds.retire_rule, s, u, rid, b.reason)
    return _call(ds.rule_detail, s, u, rid)


@router.post("/rules/{rid}/tests", status_code=201)
def add_test(rid: uuid.UUID, b: TestIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    t: DetectionTest = _call(ds.add_test, s, u, rid, b.name, b.kind, b.event)
    return {"id": str(t.id), "name": t.name, "kind": t.kind}


@router.get("/rules/{rid}/test-suggestions")
def suggestions(rid: uuid.UUID, version: int | None = None, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(ds.suggest_tests, s, u, rid, version)


@router.post("/rules/{rid}/runs", status_code=201)
def run(rid: uuid.UUID, b: RunIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    r = _call(ds.run_tests, s, u, rid, b.version)
    return {**_run(r), "validation": _call(ds.rule_detail, s, u, rid)["validation"]}


@router.post("/rules/{rid}/feedback", status_code=201)
def feedback(rid: uuid.UUID, b: FeedbackIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(ds.record_feedback, s, u, rid, b.disposition, b.alert_ref, b.reason, b.incident_id, b.version)
    return _call(ds.rule_detail, s, u, rid)["feedback"]


@router.get("/targets")
def targets(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return [{"id": str(t.id), "domain": t.domain, "technique": t.technique, "priority": t.priority, "rationale": t.rationale}
            for t in _call(ds.list_targets, s, u)]


@router.post("/targets", status_code=201)
def add_target(b: TargetIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    t: CoverageTarget = _call(ds.add_target, s, u, b.domain, b.technique, b.priority, b.rationale)
    return {"id": str(t.id), "domain": t.domain, "technique": t.technique, "priority": t.priority}


@router.get("/missed-detections")
def missed(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(ds.list_missed_detections, s, u)


@router.post("/missed-detections/incidents/{iid}", status_code=201)
def record_missed(iid: uuid.UUID, b: MissedIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    m = _call(ds.record_missed_detection, s, u, iid, b.description, b.telemetry_available, b.technique, b.domain, b.evidence_ids)
    return {"id": str(m.id)}


@router.get("/coverage")
def coverage(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(ds.coverage, s, u)


@router.get("/recommendations")
def recommendations(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(ds.recommendations, s, u)
