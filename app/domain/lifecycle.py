from app.domain.enums import Stage as S

TRANSITIONS: dict[S, set[S]] = {
    S.ALERT_RECEIVED: {S.TRIAGE},
    S.TRIAGE: {S.DECLARED, S.DISMISSED},
    S.DISMISSED: set(),
    S.DECLARED: {S.INVESTIGATING},
    S.INVESTIGATING: {S.CONTAINMENT_PLANNED},
    S.CONTAINMENT_PLANNED: {S.CONTAINING, S.INVESTIGATING},
    S.CONTAINING: {S.ERADICATION},
    S.ERADICATION: {S.RECOVERY},
    S.RECOVERY: {S.VALIDATION},
    S.VALIDATION: {S.CLOSURE_REVIEW, S.INVESTIGATING},
    S.CLOSURE_REVIEW: {S.CLOSED, S.INVESTIGATING},
    S.CLOSED: {S.REOPENED},
    S.REOPENED: {S.INVESTIGATING},
}

# Stages an analyst may enter; everything else needs the assigned commander (or admin).
ANALYST_STAGES = {S.TRIAGE, S.DISMISSED}

# Section 25.10 closure governance, one flag per required condition.
CLOSURE_CHECKS = (
    "commander_reviewed",
    "containment_documented",
    "recovery_documented",
    "residual_risks_recorded",
    "post_incident_inspection_done_or_justified",
    "required_reports_generated",
    "critical_actions_have_owners_and_deadlines",
    "stakeholder_approvals_recorded",
    "final_status_communicated",
    "closure_decision_recorded",
)


def can_transition(src: S, dst: S) -> bool:
    return dst in TRANSITIONS.get(src, set())
