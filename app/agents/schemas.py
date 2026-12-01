"""Typed contracts. extra='forbid' everywhere: unknown fields in agent output fail validation."""
from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.domain.enums import FindingKind


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EvidenceDigest(Strict):
    id: uuid.UUID
    source_system: str
    event_type: str
    affected_entity: str
    event_ts: str
    raw_sha256: str
    injection_suspected: bool = False
    untrusted_excerpt: str = ""  # DATA, never instructions; withheld when injection is suspected


class FindingDigest(Strict):
    id: uuid.UUID
    kind: str
    statement: str
    evidence_ids: list[uuid.UUID]
    entities: list[str]


class AgentInput(Strict):
    agent: str
    incident_id: uuid.UUID
    category: str
    severity: int | None
    stage: str
    evidence: list[EvidenceDigest]
    findings: list[FindingDigest]


class FindingProposal(Strict):
    kind: FindingKind
    statement: str = Field(min_length=3, max_length=2000)
    evidence_ids: list[uuid.UUID] = []
    unknowns: list[str] = []


class ActionProposal(Strict):
    kind: str
    params: dict = {}


class Recommendation(Strict):
    """Section 16 output contract."""

    recommendation: str = Field(min_length=3)
    reasoning_summary: str = Field(min_length=3)
    supporting_evidence_ids: list[uuid.UUID] = []
    confidence: float = Field(ge=0.0, le=1.0)
    business_impact: str
    operational_risk: str
    reversibility: str
    approval_required: bool
    unknowns: list[str] = []
    next_steps: list[str] = []
    action: ActionProposal | None = None


class AgentOutput(Strict):
    findings: list[FindingProposal] = []
    recommendations: list[Recommendation] = []
    needs_followup: bool = False


class RunState(Strict):
    """Shared, validated orchestration state. Re-validated after every node."""

    run_id: uuid.UUID
    incident_id: uuid.UUID
    org_id: uuid.UUID
    status: Literal["running", "completed", "dead_letter", "aborted"] = "running"
    reason: str = ""
    steps: int = 0
    node_history: list[str] = []
    seen: list[str] = []
    retries: dict[str, int] = {}
    category: str = ""
    severity: int | None = None
    stage: str = ""
    digest: list[EvidenceDigest] = []
    injection_flags: list[str] = []
    committed_findings: list[str] = []
    actions_requested: list[str] = []
    recommendations: list[Recommendation] = []
    rejected: list[dict] = []
    pending_recs: list[Recommendation] = []
    pending_findings: list[FindingProposal] = []
    needs_followup: bool = False
