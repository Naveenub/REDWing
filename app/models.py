from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, Uuid, event,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def aware(d: dt.datetime) -> dt.datetime:
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def _id() -> uuid.UUID:
    return uuid.uuid4()


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("org_id", "email"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), index=True)
    email: Mapped[str] = mapped_column(String(320))
    role: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(64))
    severity: Mapped[int | None] = mapped_column(Integer, nullable=True)
    severity_rationale: Mapped[dict] = mapped_column(JSON, default=dict)
    stage: Mapped[str] = mapped_column(String(32), default="alert_received")
    commander_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    closure_checklist: Mapped[dict] = mapped_column(JSON, default=dict)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)


class IncidentTransition(Base):
    __tablename__ = "incident_transitions"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    from_stage: Mapped[str] = mapped_column(String(32))
    to_stage: Mapped[str] = mapped_column(String(32))
    actor_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    reason: Mapped[str] = mapped_column(Text, default="")
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class Evidence(Base):
    """Append-only. Raw payload is stored as canonical JSON text and hashed at ingestion."""

    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("incident_id", "source_system", "source_event_id"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    source_system: Mapped[str] = mapped_column(String(100))
    source_event_id: Mapped[str] = mapped_column(String(200))
    event_type: Mapped[str] = mapped_column(String(100))
    affected_entity: Mapped[str] = mapped_column(String(300))
    event_ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    ingested_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    raw_ref: Mapped[str] = mapped_column(String(500))
    raw_canonical: Mapped[str] = mapped_column(Text)
    raw_sha256: Mapped[str] = mapped_column(String(64))
    normalized: Mapped[dict] = mapped_column(JSON, default=dict)
    collection_method: Mapped[str] = mapped_column(String(100))
    confidence: Mapped[float] = mapped_column(default=0.5)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    added_by: Mapped[uuid.UUID] = mapped_column(Uuid)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    kind: Mapped[str] = mapped_column(String(20))
    statement: Mapped[str] = mapped_column(Text)
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    unknowns: Mapped[list] = mapped_column(JSON, default=list)
    author_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class ActionRequest(Base):
    __tablename__ = "action_requests"
    __table_args__ = (UniqueConstraint("org_id", "idempotency_key"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    kind: Mapped[str] = mapped_column(String(100))
    level: Mapped[int] = mapped_column(Integer)
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    rationale: Mapped[str] = mapped_column(Text, default="")
    rollback_plan: Mapped[str] = mapped_column(Text, default="")
    requested_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    status: Mapped[str] = mapped_column(String(24))
    idempotency_key: Mapped[str] = mapped_column(String(200))
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    execution_result: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class ApprovalRecord(Base):
    __tablename__ = "approval_records"
    __table_args__ = (UniqueConstraint("action_id", "approver_id"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    action_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("action_requests.id"), index=True)
    approver_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    approved: Mapped[bool] = mapped_column(Boolean)
    comment: Mapped[str] = mapped_column(Text, default="")
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class AuditRecord(Base):
    """Append-only, hash-chained per organization."""

    __tablename__ = "audit_records"
    __table_args__ = (Index("ix_audit_org_id", "org_id", "id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    action: Mapped[str] = mapped_column(String(100))
    entity_type: Mapped[str] = mapped_column(String(50))
    entity_id: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    at_iso: Mapped[str] = mapped_column(String(40))
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


def _immutable(mapper, connection, target):
    raise PermissionError(f"{type(target).__name__} rows are append-only")


for _cls in (Evidence, AuditRecord, ApprovalRecord, IncidentTransition):
    event.listen(_cls, "before_update", _immutable)
    event.listen(_cls, "before_delete", _immutable)


class Workstream(Base):
    __tablename__ = "workstreams"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    objective: Mapped[str] = mapped_column(Text)
    owner_id: Mapped[uuid.UUID] = mapped_column(Uuid)  # always a human
    status: Mapped[str] = mapped_column(String(16), default="open")
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class Task(Base):
    __tablename__ = "tasks"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    workstream_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workstreams.id"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    owner_id: Mapped[uuid.UUID] = mapped_column(Uuid)  # always a human
    status: Mapped[str] = mapped_column(String(16), default="open")
    blocked_reason: Mapped[str] = mapped_column(Text, default="")
    due_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)


class Decision(Base):
    """Append-only human decision record."""

    __tablename__ = "decisions"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    title: Mapped[str] = mapped_column(String(300))
    chosen_option: Mapped[str] = mapped_column(Text)
    options_considered: Mapped[list] = mapped_column(JSON, default=list)
    rationale: Mapped[str] = mapped_column(Text)
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    decided_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class Handoff(Base):
    __tablename__ = "handoffs"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    from_commander_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    to_commander_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|acknowledged|cancelled
    snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    resolved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_comment: Mapped[str] = mapped_column(Text, default="")


class AgentRun(Base):
    __tablename__ = "agent_runs"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    triggered_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    agent_user_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    backend: Mapped[str] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(20))  # completed|dead_letter|aborted
    reason: Mapped[str] = mapped_column(Text, default="")
    steps: Mapped[list] = mapped_column(JSON, default=list)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AgentStepCache(Base):
    """Idempotent node execution: identical (incident, agent, input) reuses the validated output."""

    __tablename__ = "agent_step_cache"
    __table_args__ = (UniqueConstraint("org_id", "key"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    key: Mapped[str] = mapped_column(String(64))
    output: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class AgentRecommendation(Base):
    __tablename__ = "agent_recommendations"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agent_runs.id"), index=True)
    agent: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSON)
    action_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


for _cls in (Decision,):
    event.listen(_cls, "before_update", _immutable)
    event.listen(_cls, "before_delete", _immutable)


class RemediationAction(Base):
    __tablename__ = "remediation_actions"
    __table_args__ = (UniqueConstraint("org_id", "incident_id", "finding_id"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(48))
    business_justification: Mapped[str] = mapped_column(Text)
    auto_generated: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    factors: Mapped[dict] = mapped_column(JSON, default=dict)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    priority: Mapped[int] = mapped_column(Integer, index=True)
    priority_rationale: Mapped[dict] = mapped_column(JSON, default=dict)
    priority_provisional: Mapped[bool] = mapped_column(Boolean, default=False)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    responsible_team: Mapped[str] = mapped_column(String(200), default="")
    approver_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    due_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dependencies: Mapped[list] = mapped_column(JSON, default=list)
    implementation_plan: Mapped[str] = mapped_column(Text, default="")
    acceptance_criteria: Mapped[str] = mapped_column(Text, default="")
    verification_procedure: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(24), index=True)
    blocked_reason: Mapped[str] = mapped_column(Text, default="")
    completion_evidence: Mapped[list] = mapped_column(JSON, default=list)
    implemented_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    plan_approved_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    plan_approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closure_approved_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    closure_approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closure_comment: Mapped[str] = mapped_column(Text, default="")
    escalated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    escalation_count: Mapped[int] = mapped_column(Integer, default=0)
    source_ref: Mapped[str | None] = mapped_column(String(200), nullable=True, index=True)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)


class ActionVerification(Base):
    """Append-only record of every verification attempt and the checks behind it."""

    __tablename__ = "action_verifications"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    action_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("remediation_actions.id"), index=True)
    verifier_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    passed: Mapped[bool] = mapped_column(Boolean)
    checks: Mapped[list] = mapped_column(JSON)
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class RiskAcceptance(Base):
    __tablename__ = "risk_acceptances"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    action_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("remediation_actions.id"), index=True)
    risk_owner_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    approved_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    justification: Mapped[str] = mapped_column(Text)
    compensating_controls: Mapped[list] = mapped_column(JSON)
    review_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(12), default="active")  # active|expired
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


for _cls in (ActionVerification,):
    event.listen(_cls, "before_update", _immutable)
    event.listen(_cls, "before_delete", _immutable)


class Inspection(Base):
    __tablename__ = "inspections"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    category: Mapped[str] = mapped_column(String(32))
    owner_id: Mapped[uuid.UUID] = mapped_column(Uuid)  # always a human
    scope: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(24), default="planned")  # planned|in_progress|completed|incomplete_justified
    evidence_reviewed: Mapped[list] = mapped_column(JSON, default=list)
    checks: Mapped[list] = mapped_column(JSON, default=list)
    confirmed_findings: Mapped[list] = mapped_column(JSON, default=list)
    unresolved_hypotheses: Mapped[list] = mapped_column(JSON, default=list)
    residual_risks: Mapped[list] = mapped_column(JSON, default=list)
    failed_checks: Mapped[list] = mapped_column(JSON, default=list)
    recommended_actions: Mapped[list] = mapped_column(JSON, default=list)
    verification_status: Mapped[str] = mapped_column(String(24), default="unverified")
    data_exposure: Mapped[str] = mapped_column(String(16), default="undetermined")
    data_exposure_evidence: Mapped[list] = mapped_column(JSON, default=list)
    incomplete_justification: Mapped[str] = mapped_column(Text, default="")
    justified_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    ran_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class HuntSession(Base):
    __tablename__ = "hunt_sessions"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    indicators: Mapped[list] = mapped_column(JSON)
    window_start: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    expected_sources: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(12), default="planned")
    assessment: Mapped[str] = mapped_column(String(48), default="not_run")
    results: Mapped[dict] = mapped_column(JSON, default=dict)
    coverage_limitations: Mapped[list] = mapped_column(JSON, default=list)
    confirmed_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    confirm_rationale: Mapped[str] = mapped_column(Text, default="")
    confirm_evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    ran_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RootCauseAnalysis(Base):
    __tablename__ = "root_cause_analyses"
    __table_args__ = (UniqueConstraint("org_id", "incident_id", "version"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    status: Mapped[str] = mapped_column(String(12), default="draft")  # draft|reviewed|approved
    author_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    causes: Mapped[list] = mapped_column(JSON, default=list)
    five_whys: Mapped[list] = mapped_column(JSON, default=list)
    attack_chain: Mapped[list] = mapped_column(JSON, default=list)
    root_cause_status: Mapped[str] = mapped_column(String(16), default="undetermined")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)
    reviewed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Report(Base):
    """Generated only from persisted records. Reviewed/approved versions are never edited; revisions are new rows."""

    __tablename__ = "reports"
    __table_args__ = (UniqueConstraint("org_id", "incident_id", "type", "version"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    type: Mapped[str] = mapped_column(String(24))
    version: Mapped[int] = mapped_column(Integer, default=1)
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    status: Mapped[str] = mapped_column(String(12), default="draft")  # draft|reviewed|approved
    author_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    author_role: Mapped[str] = mapped_column(String(32))
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    content: Mapped[dict] = mapped_column(JSON, default=dict)
    missing_information: Mapped[list] = mapped_column(JSON, default=list)
    source_refs: Mapped[dict] = mapped_column(JSON, default=dict)
    synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    generated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    reviewed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Lesson(Base):
    __tablename__ = "lessons"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    aspect: Mapped[str] = mapped_column(String(24))
    verdict: Mapped[str] = mapped_column(String(20))  # worked_well|needs_improvement
    observation: Mapped[str] = mapped_column(Text)
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    author_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class Improvement(Base):
    __tablename__ = "improvements"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    lesson_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    type: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    theme: Mapped[str] = mapped_column(String(80), index=True)
    source_refs: Mapped[dict] = mapped_column(JSON, default=dict)
    owner_id: Mapped[uuid.UUID] = mapped_column(Uuid)  # always a human
    priority: Mapped[int] = mapped_column(Integer)
    target_date: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(12), default="open")  # open|in_progress|done|cancelled
    completion_note: Mapped[str] = mapped_column(Text, default="")
    cancel_reason: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TelemetrySource(Base):
    __tablename__ = "telemetry_sources"
    __table_args__ = (UniqueConstraint("org_id", "name"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    name: Mapped[str] = mapped_column(String(120))
    domain: Mapped[str] = mapped_column(String(24))
    status: Mapped[str] = mapped_column(String(10))  # active|degraded|absent, asserted by a human
    notes: Mapped[str] = mapped_column(Text, default="")
    updated_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)


class DetectionRule(Base):
    __tablename__ = "detection_rules"
    __table_args__ = (UniqueConstraint("org_id", "name"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    name: Mapped[str] = mapped_column(String(120))
    format: Mapped[str] = mapped_column(String(16))  # sigma|yara|siem_query|cloud_native
    domain: Mapped[str] = mapped_column(String(24), index=True)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    status: Mapped[str] = mapped_column(String(10), default="active")  # active|retired
    retired_reason: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class RuleVersion(Base):
    """Immutable. A change to content or metadata is always a new version."""

    __tablename__ = "rule_versions"
    __table_args__ = (UniqueConstraint("rule_id", "version"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("detection_rules.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    content: Mapped[str] = mapped_column(Text)
    content_sha256: Mapped[str] = mapped_column(String(64))
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    engine_support: Mapped[str] = mapped_column(String(24))  # supported|unsupported|no_local_engine
    engine_reasons: Mapped[list] = mapped_column(JSON, default=list)
    change_note: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class DetectionTest(Base):
    __tablename__ = "detection_tests"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("detection_rules.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(10))  # positive|negative
    event: Mapped[dict] = mapped_column(JSON)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class TestRun(Base):
    __test__ = False  # not a pytest class
    __tablename__ = "detection_test_runs"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("detection_rules.id"), index=True)
    rule_version_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("rule_versions.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    passed: Mapped[bool] = mapped_column(Boolean)
    test_ids: Mapped[list] = mapped_column(JSON)
    results: Mapped[list] = mapped_column(JSON)
    regressions: Mapped[list] = mapped_column(JSON, default=list)
    ran_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    ran_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class AlertFeedback(Base):
    __tablename__ = "alert_feedback"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("detection_rules.id"), index=True)
    rule_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    disposition: Mapped[str] = mapped_column(String(24))
    alert_ref: Mapped[str] = mapped_column(String(200))
    incident_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    recorded_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class MissedDetection(Base):
    __tablename__ = "missed_detections"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"), index=True)
    description: Mapped[str] = mapped_column(Text)
    technique: Mapped[str | None] = mapped_column(String(12), nullable=True)
    domain: Mapped[str | None] = mapped_column(String(24), nullable=True)
    telemetry_available: Mapped[bool] = mapped_column(Boolean)
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    recorded_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class CoverageTarget(Base):
    __tablename__ = "coverage_targets"
    __table_args__ = (UniqueConstraint("org_id", "domain", "technique"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    domain: Mapped[str] = mapped_column(String(24))
    technique: Mapped[str] = mapped_column(String(12))
    priority: Mapped[int] = mapped_column(Integer)
    rationale: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


for _cls in (RuleVersion, DetectionTest, TestRun, AlertFeedback, MissedDetection):
    event.listen(_cls, "before_update", _immutable)
    event.listen(_cls, "before_delete", _immutable)


class ConnectorConfig(Base):
    """Stores only a secret *reference*, never a credential value."""

    __tablename__ = "connector_configs"
    __table_args__ = (UniqueConstraint("org_id", "name"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    name: Mapped[str] = mapped_column(String(80))
    adapter: Mapped[str] = mapped_column(String(48))
    mode: Mapped[str] = mapped_column(String(8))  # fixture (SIMULATED) | live
    settings: Mapped[dict] = mapped_column(JSON, default=dict)
    secret_ref: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    expected_interval_s: Mapped[int] = mapped_column(Integer, default=3600)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)


class ConnectorState(Base):
    __tablename__ = "connector_states"
    connector_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("connector_configs.id"), primary_key=True)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    cursor: Mapped[str | None] = mapped_column(Text, nullable=True)  # resume point of an interrupted sync
    watermark: Mapped[str | None] = mapped_column(String(40), nullable=True)  # newest event time ingested
    last_attempt_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    last_error_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    total_ingested: Mapped[int] = mapped_column(Integer, default=0)


class SyncRun(Base):
    __tablename__ = "sync_runs"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    connector_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("connector_configs.id"), index=True)
    triggered_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    status: Mapped[str] = mapped_column(String(10), default="running")  # running|completed|partial|failed
    pages: Mapped[int] = mapped_column(Integer, default=0)
    fetched: Mapped[int] = mapped_column(Integer, default=0)
    ingested: Mapped[int] = mapped_column(Integer, default=0)
    duplicates: Mapped[int] = mapped_column(Integer, default=0)
    event_errors: Mapped[int] = mapped_column(Integer, default=0)
    retries: Mapped[int] = mapped_column(Integer, default=0)
    waited_ms: Mapped[int] = mapped_column(Integer, default=0)
    error_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    samples: Mapped[list] = mapped_column(JSON, default=list)
    synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TelemetryEvent(Base):
    """Append-only raw telemetry as collected. Evidence copies keep the same canonical payload and hash."""

    __tablename__ = "telemetry_events"
    __table_args__ = (UniqueConstraint("org_id", "source_system", "source_event_id"), Index("ix_telemetry_org_ts", "org_id", "event_ts"))
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=_id)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    connector_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("connector_configs.id"), index=True)
    source_system: Mapped[str] = mapped_column(String(100))
    source_event_id: Mapped[str] = mapped_column(String(200))
    event_type: Mapped[str] = mapped_column(String(200))
    affected_entity: Mapped[str] = mapped_column(String(300))
    event_ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    ingested_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=now)
    alert: Mapped[bool] = mapped_column(Boolean, default=False)
    severity_hint: Mapped[str | None] = mapped_column(String(16), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(12), nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    raw_canonical: Mapped[str] = mapped_column(Text)
    raw_sha256: Mapped[str] = mapped_column(String(64))
    normalized: Mapped[dict] = mapped_column(JSON, default=dict)
    synthetic: Mapped[bool] = mapped_column(Boolean, default=False)


for _cls in (TelemetryEvent,):
    event.listen(_cls, "before_update", _immutable)
    event.listen(_cls, "before_delete", _immutable)
