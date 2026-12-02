from enum import Enum, IntEnum

from pydantic import BaseModel, Field


class RStatus(str, Enum):
    OPEN = "open"
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    BLOCKED = "blocked"
    PENDING_APPROVAL = "pending_approval"
    IMPLEMENTED = "implemented"
    PENDING_VERIFICATION = "pending_verification"
    VERIFIED = "verified"
    CLOSED = "closed"
    RISK_ACCEPTED = "risk_accepted"
    REOPENED = "reopened"


class Category(str, Enum):
    SECURITY = "security_remediation"
    INFRASTRUCTURE = "infrastructure_remediation"
    IDENTITY = "identity_remediation"
    ENDPOINT = "endpoint_remediation"
    NETWORK = "network_remediation"
    CLOUD = "cloud_security_improvement"
    APPSEC = "application_security_improvement"
    DETECTION = "detection_engineering_improvement"
    LOGGING = "logging_monitoring_improvement"
    PROCESS = "process_improvement"
    TRAINING = "training_readiness"
    COMPLIANCE = "compliance_governance"


class Priority(IntEnum):
    CRITICAL = 1
    HIGH = 2
    MEDIUM = 3
    LOW = 4


RESOLVED = {RStatus.VERIFIED.value, RStatus.CLOSED.value, RStatus.RISK_ACCEPTED.value}
# Generic owner/commander transitions. Verified, closed, risk_accepted, implemented and plan approval
# have dedicated functions with their own guards and can never be reached through these pairs.
GENERIC = {
    ("assigned", "in_progress"), ("assigned", "pending_approval"), ("assigned", "blocked"),
    ("in_progress", "blocked"), ("blocked", "assigned"), ("blocked", "in_progress"),
    ("implemented", "pending_verification"), ("implemented", "in_progress"),
    ("reopened", "assigned"), ("reopened", "in_progress"),
}
NEEDS_PLAN_APPROVAL = {Priority.CRITICAL, Priority.HIGH}


class Factors(BaseModel):
    """0 (none) .. 3 (extreme). implementation_complexity orders work inside a tier; it never lowers priority."""

    risk_reduction: int = Field(ge=0, le=3)
    business_impact: int = Field(ge=0, le=3)
    exploitability: int = Field(ge=0, le=3)
    exposure: int = Field(ge=0, le=3)
    asset_criticality: int = Field(ge=0, le=3)
    recurrence_likelihood: int = Field(ge=0, le=3)
    regulatory_implications: int = Field(ge=0, le=3)
    implementation_complexity: int = Field(ge=0, le=3, default=1)


class PriorityCriteria(BaseModel):
    weights: dict[str, int] = {
        "risk_reduction": 3, "exploitability": 3, "asset_criticality": 3, "exposure": 2,
        "business_impact": 2, "recurrence_likelihood": 2, "regulatory_implications": 2,
    }
    critical_min: int = 36
    high_min: int = 24
    medium_min: int = 12


def compute_priority(f: Factors, c: PriorityCriteria | None = None) -> tuple[Priority, int, dict]:
    c = c or PriorityCriteria()
    score = sum(getattr(f, k) * w for k, w in c.weights.items())
    p = (Priority.CRITICAL if score >= c.critical_min else Priority.HIGH if score >= c.high_min
         else Priority.MEDIUM if score >= c.medium_min else Priority.LOW)
    floors = []
    if f.asset_criticality == 3 and f.exploitability == 3 and p > Priority.HIGH:
        p = Priority.HIGH
        floors.append("critical asset with high exploitability => at least HIGH")
    if f.regulatory_implications == 3 and p > Priority.HIGH:
        p = Priority.HIGH
        floors.append("regulatory implications => at least HIGH")
    return p, score, {"score": score, "max_score": 3 * sum(c.weights.values()), "floors_applied": floors,
                      "provisional": False}


def provisional_priority(incident_severity: int | None) -> tuple[Priority, dict]:
    """Auto-generated actions get a provisional tier from incident severity, never CRITICAL, until a human assesses."""
    p = {1: Priority.HIGH, 2: Priority.HIGH, 3: Priority.MEDIUM, 4: Priority.LOW}.get(incident_severity or 0,
                                                                                        Priority.MEDIUM)
    return p, {"provisional": True, "basis": f"incident severity {incident_severity}", "factors": "not yet assessed"}
