from enum import Enum, IntEnum


class Role(str, Enum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    COMMANDER = "incident_commander"
    APPROVER = "approver"
    ADMIN = "security_admin"
    AGENT = "agent"  # service identity; can never approve or transition
    COMPLIANCE = "compliance_legal"  # legal/privacy/compliance reviewer; only role that approves regulatory reports


class Stage(str, Enum):
    ALERT_RECEIVED = "alert_received"
    TRIAGE = "triage"
    DISMISSED = "dismissed"
    DECLARED = "declared"
    INVESTIGATING = "investigating"
    CONTAINMENT_PLANNED = "containment_planned"
    CONTAINING = "containing"
    ERADICATION = "eradication"
    RECOVERY = "recovery"
    VALIDATION = "validation"
    CLOSURE_REVIEW = "closure_review"
    CLOSED = "closed"
    REOPENED = "reopened"


class Severity(IntEnum):
    SEV1 = 1  # critical
    SEV2 = 2
    SEV3 = 3
    SEV4 = 4


class FindingKind(str, Enum):
    CONFIRMED = "confirmed"
    CORROBORATED = "corroborated"
    HYPOTHESIS = "hypothesis"
    UNKNOWN = "unknown"
    CONTRADICTORY = "contradictory"


class ActionLevel(IntEnum):
    READ_ONLY = 0
    PREPARE = 1
    HUMAN_APPROVED = 2
    HIGH_IMPACT = 3


class ActionStatus(str, Enum):
    PREPARED = "prepared"  # level 0/1: never executable
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    EXECUTED = "executed"
