from __future__ import annotations

import datetime as dt
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import services as svc
from app.config import settings
from app.db import get_session
from app.domain import audit
from app.domain.enums import ActionLevel, FindingKind, Severity, Stage
from app.domain.severity import SeverityInputs
from app.models import ActionRequest, Evidence, Finding, Incident, User

app = FastAPI(title="AI Incident Commander", version="0.1.0")


def current_user(x_user_id: str | None = Header(default=None), s: Session = Depends(get_session)) -> User:
    # SIMULATED auth for local development only. OIDC is PLANNED and not implemented.
    if settings.auth_mode != "dev":
        raise HTTPException(501, "auth mode not implemented")
    try:
        uid = uuid.UUID(x_user_id or "")
    except ValueError:
        raise HTTPException(401, "missing or invalid X-User-Id")
    u = s.get(User, uid)
    if not u:
        raise HTTPException(401, "unknown user")
    return u


def _call(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except svc.Forbidden as e:
        raise HTTPException(403, str(e))
    except svc.NotFound as e:
        raise HTTPException(404, str(e))
    except svc.Conflict as e:
        raise HTTPException(409, str(e))
    except svc.Invalid as e:
        raise HTTPException(422, str(e))


def _inc(i: Incident) -> dict:
    return {"id": str(i.id), "title": i.title, "category": i.category, "severity": i.severity,
            "severity_rationale": i.severity_rationale, "stage": i.stage,
            "commander_id": str(i.commander_id) if i.commander_id else None,
            "closure_checklist": i.closure_checklist, "synthetic": i.is_synthetic}


def _act(a: ActionRequest) -> dict:
    return {"id": str(a.id), "incident_id": str(a.incident_id), "kind": a.kind, "level": a.level,
            "status": a.status, "expires_at": a.expires_at, "execution_result": a.execution_result}


class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    category: str
    synthetic: bool = False


class CommanderIn(BaseModel):
    commander_id: uuid.UUID


class SeverityIn(BaseModel):
    inputs: SeverityInputs
    override: Severity | None = None
    reason: str = ""


class TransitionIn(BaseModel):
    to: Stage
    reason: str = ""


class ClosureIn(BaseModel):
    key: str
    value: bool = True


class EvidenceIn(BaseModel):
    source_system: str
    source_event_id: str
    event_type: str
    affected_entity: str
    event_ts: dt.datetime
    raw: dict
    raw_ref: str
    normalized: dict = {}
    collection_method: str = "manual"
    confidence: float = Field(ge=0, le=1, default=0.5)
    synthetic: bool = False


class FindingIn(BaseModel):
    kind: FindingKind
    statement: str
    evidence_ids: list[uuid.UUID] = []
    unknowns: list[str] = []


class ActionIn(BaseModel):
    kind: str
    level: ActionLevel
    params: dict = {}
    idempotency_key: str
    rationale: str = ""
    rollback_plan: str = ""


class ApprovalIn(BaseModel):
    approve: bool = True
    comment: str = ""


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/incidents", status_code=201)
def create_incident(b: IncidentIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _inc(_call(svc.create_incident, s, u, b.title, b.category, b.synthetic))


@app.get("/incidents")
def list_incidents(u: User = Depends(current_user), s: Session = Depends(get_session)):
    rows = s.scalars(select(Incident).where(Incident.org_id == u.org_id).order_by(Incident.created_at.desc()))
    return [_inc(i) for i in rows]


@app.get("/incidents/{iid}")
def get_incident(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _inc(_call(svc.get_incident, s, u, iid))


@app.post("/incidents/{iid}/commander")
def assign_commander(iid: uuid.UUID, b: CommanderIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _inc(_call(svc.assign_commander, s, u, iid, b.commander_id))


@app.post("/incidents/{iid}/severity")
def severity(iid: uuid.UUID, b: SeverityIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _inc(_call(svc.assess_severity, s, u, iid, b.inputs, b.override, b.reason))


@app.post("/incidents/{iid}/transition")
def transition(iid: uuid.UUID, b: TransitionIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _inc(_call(svc.transition, s, u, iid, b.to, b.reason))


@app.post("/incidents/{iid}/closure-checks")
def closure(iid: uuid.UUID, b: ClosureIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _inc(_call(svc.set_closure_check, s, u, iid, b.key, b.value))


@app.post("/incidents/{iid}/evidence", status_code=201)
def add_evidence(iid: uuid.UUID, b: EvidenceIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    e = _call(svc.add_evidence, s, u, iid, **b.model_dump())
    return {"id": str(e.id), "raw_sha256": e.raw_sha256}


@app.get("/incidents/{iid}/evidence")
def list_evidence(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    rows = s.scalars(select(Evidence).where(Evidence.incident_id == iid, Evidence.org_id == u.org_id)
                     .order_by(Evidence.event_ts))
    return [{"id": str(e.id), "source_system": e.source_system, "source_event_id": e.source_event_id,
             "event_type": e.event_type, "affected_entity": e.affected_entity, "event_ts": e.event_ts,
             "raw_sha256": e.raw_sha256, "synthetic": e.is_synthetic} for e in rows]


@app.get("/incidents/{iid}/evidence/verify")
def verify_evidence(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(svc.verify_evidence, s, u, iid)


@app.post("/incidents/{iid}/findings", status_code=201)
def add_finding(iid: uuid.UUID, b: FindingIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    f = _call(svc.add_finding, s, u, iid, b.kind, b.statement, b.evidence_ids, b.unknowns)
    return {"id": str(f.id), "kind": f.kind}


@app.get("/incidents/{iid}/findings")
def list_findings(iid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc.get_incident, s, u, iid)
    rows = s.scalars(select(Finding).where(Finding.incident_id == iid, Finding.org_id == u.org_id))
    return [{"id": str(f.id), "kind": f.kind, "statement": f.statement, "evidence_ids": f.evidence_ids,
             "unknowns": f.unknowns} for f in rows]


@app.post("/incidents/{iid}/actions", status_code=201)
def request_action(iid: uuid.UUID, b: ActionIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _act(_call(svc.request_action, s, u, iid, **b.model_dump()))


@app.post("/actions/{aid}/approval")
def approve(aid: uuid.UUID, b: ApprovalIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _act(_call(svc.approve_action, s, u, aid, b.approve, b.comment))


@app.post("/actions/{aid}/execute")
def execute(aid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _act(_call(svc.execute_action, s, u, aid))


@app.get("/audit/verify")
def audit_verify(u: User = Depends(current_user), s: Session = Depends(get_session)):
    _call(svc._require, s, u, "audit.verify")
    return audit.verify_chain(s, u.org_id)


from app.api.coordination import router as coordination_router  # noqa: E402

app.include_router(coordination_router)

from app.api.remediation import router as remediation_router  # noqa: E402

app.include_router(remediation_router)

from app.api.postincident import router as postincident_router  # noqa: E402

app.include_router(postincident_router)

from app.api.reports import router as reports_router  # noqa: E402

app.include_router(reports_router)

from app.api.ui import router as ui_router  # noqa: E402

app.include_router(ui_router)

from app.api.detection import router as detection_router  # noqa: E402

app.include_router(detection_router)

from app.api.connectors import router as connectors_router  # noqa: E402

app.include_router(connectors_router)
