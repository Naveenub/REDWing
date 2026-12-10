from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.main import _call, _inc, current_user
from app.connectors import service as cs
from app.db import get_session
from app.models import User

router = APIRouter()


class ConnectorIn(BaseModel):
    name: str
    adapter: str
    mode: str = "fixture"
    settings: dict = {}  # non-secret settings only; credentials are referenced by name, never sent here
    secret_ref: str | None = None
    expected_interval_s: int = 3600


class EnabledIn(BaseModel):
    enabled: bool


class EventIdsIn(BaseModel):
    event_ids: list[uuid.UUID]


@router.get("/connectors/adapters")
def adapters(u: User = Depends(current_user)):
    return cs.list_adapters()


@router.get("/connectors")
def connectors(u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(cs.list_connectors, s, u)


@router.post("/connectors", status_code=201)
def create(b: ConnectorIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    c = _call(cs.create_connector, s, u, b.name, b.adapter, b.mode, b.settings, b.secret_ref, b.expected_interval_s)
    return cs.view(s, c)


@router.get("/connectors/{cid}")
def detail(cid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(cs.connector_detail, s, u, cid)


@router.post("/connectors/{cid}/enabled")
def enabled(cid: uuid.UUID, b: EnabledIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    c = _call(cs.set_enabled, s, u, cid, b.enabled)
    return cs.view(s, c)


@router.post("/connectors/{cid}/sync", status_code=201)
def sync(cid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    """Runs one sync inline and returns the recorded run, including failed runs (a failure is a recorded result, not a server error)."""
    return cs.run_view(_call(cs.run_sync, s, u, cid))


@router.get("/connectors/{cid}/runs")
def runs(cid: uuid.UUID, limit: int = 20, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(cs.list_runs, s, u, cid, limit)


@router.post("/connectors/{cid}/self-test")
def self_test(cid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(cs.self_test, s, u, cid)


@router.get("/telemetry/events")
def events(connector_id: uuid.UUID | None = None, entity: str | None = None, alerts_only: bool = False, q: str | None = None,
           since: dt.datetime | None = None, until: dt.datetime | None = None, limit: int = Query(100, ge=1, le=500),
           u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _call(cs.list_events, s, u, connector_id=connector_id, entity=entity, alerts_only=alerts_only, q=q, since=since, until=until, limit=limit)


@router.post("/telemetry/events/{eid}/incident", status_code=201)
def incident_from_alert(eid: uuid.UUID, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return _inc(_call(cs.create_incident_from_alert, s, u, eid))


@router.post("/incidents/{iid}/evidence/from-telemetry", status_code=201)
def attach(iid: uuid.UUID, b: EventIdsIn, u: User = Depends(current_user), s: Session = Depends(get_session)):
    return {"evidence_ids": _call(cs.attach_to_incident, s, u, iid, b.event_ids)}
