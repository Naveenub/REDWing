from pydantic import BaseModel, Field

from app.domain.enums import Severity


class SeverityInputs(BaseModel):
    """Each factor is 0 (none) .. 3 (extreme). evidence_confidence is reported, never used to lower severity."""

    business_impact: int = Field(ge=0, le=3)
    data_sensitivity: int = Field(ge=0, le=3)
    scope: int = Field(ge=0, le=3)
    privilege_level: int = Field(ge=0, le=3)
    threat_activity: int = Field(ge=0, le=3)
    operational_disruption: int = Field(ge=0, le=3)
    continued_compromise_potential: int = Field(ge=0, le=3)
    evidence_confidence: float = Field(ge=0.0, le=1.0, default=0.5)


class SeverityCriteria(BaseModel):
    """Configurable per organization (default only for now; per-org storage is PLANNED)."""

    weights: dict[str, int] = {
        "business_impact": 3,
        "data_sensitivity": 3,
        "scope": 2,
        "privilege_level": 2,
        "threat_activity": 3,
        "operational_disruption": 2,
        "continued_compromise_potential": 3,
    }
    sev1_min: int = 33
    sev2_min: int = 20
    sev3_min: int = 10


def compute(inputs: SeverityInputs, criteria: SeverityCriteria | None = None) -> tuple[Severity, dict]:
    c = criteria or SeverityCriteria()
    score = sum(getattr(inputs, k) * w for k, w in c.weights.items())
    sev = (
        Severity.SEV1 if score >= c.sev1_min
        else Severity.SEV2 if score >= c.sev2_min
        else Severity.SEV3 if score >= c.sev3_min
        else Severity.SEV4
    )
    floors: list[str] = []
    if inputs.data_sensitivity == 3 and inputs.scope >= 2 and sev > Severity.SEV2:
        sev = Severity.SEV2
        floors.append("sensitive data with broad scope => at least SEV-2")
    if inputs.threat_activity == 3 and inputs.privilege_level == 3 and sev > Severity.SEV1:
        sev = Severity.SEV1
        floors.append("active threat with top privilege => SEV-1")
    return sev, {
        "score": score,
        "max_score": 3 * sum(c.weights.values()),
        "floors_applied": floors,
        "evidence_confidence": inputs.evidence_confidence,
    }


def reassess(prior: Severity | None, computed: Severity) -> Severity:
    """Never auto-downgrade: lowering severity is a human override with a recorded reason."""
    return computed if prior is None else min(prior, computed)
