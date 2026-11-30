import datetime as dt

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.main import app
from app.db import Base, get_session
from app.domain.enums import Role
from app.models import Organization, User
from app.domain.severity import SeverityInputs


@pytest.fixture()
def maker():
    eng = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(eng)
    return sessionmaker(bind=eng, expire_on_commit=False)


@pytest.fixture()
def session(maker):
    with maker() as s:
        yield s


def make_user(s: Session, org, role: Role, email: str) -> User:
    u = User(org_id=org.id, email=email, role=role.value)
    s.add(u)
    s.commit()
    return u


@pytest.fixture()
def world(session):
    org = Organization(name="Acme (synthetic)")
    other = Organization(name="Other (synthetic)")
    session.add_all([org, other])
    session.commit()
    w = {"org": org, "other_org": other}
    for role in Role:
        w[role.value] = make_user(session, org, role, f"{role.value}@acme.test")
    w["other_admin"] = make_user(session, other, Role.ADMIN, "admin@other.test")
    w["approver2"] = make_user(session, org, Role.APPROVER, "approver2@acme.test")
    w["commander2"] = make_user(session, org, Role.COMMANDER, "commander2@acme.test")
    return w


@pytest.fixture()
def client(maker):
    def _s():
        with maker() as s:
            yield s
    app.dependency_overrides[get_session] = _s
    yield TestClient(app)
    app.dependency_overrides.clear()


HIGH = SeverityInputs(business_impact=3, data_sensitivity=3, scope=2, privilege_level=3,
                      threat_activity=3, operational_disruption=2, continued_compromise_potential=3)
LOW = SeverityInputs(business_impact=0, data_sensitivity=0, scope=0, privilege_level=0,
                     threat_activity=0, operational_disruption=0, continued_compromise_potential=0,
                     evidence_confidence=0.1)
TS = dt.datetime(2026, 11, 1, 12, 0, tzinfo=dt.timezone.utc)
