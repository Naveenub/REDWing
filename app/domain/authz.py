from app.domain.enums import ActionLevel, Role

R = Role

PERMISSIONS: dict[str, set[Role]] = {
    "incident.create": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},
    "incident.read": {R.VIEWER, R.ANALYST, R.COMMANDER, R.APPROVER, R.ADMIN, R.AGENT},
    "incident.assign_commander": {R.COMMANDER, R.ADMIN},
    "incident.severity": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},
    "incident.severity_override": {R.COMMANDER, R.ADMIN},
    "evidence.add": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},
    "finding.add": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},
    "closure.check": {R.COMMANDER, R.ADMIN},
    "action.request": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},
    "action.approve": {R.APPROVER, R.COMMANDER, R.ADMIN},  # AGENT deliberately absent
    "action.approve_l3": {R.COMMANDER, R.ADMIN},
    "action.execute": {R.COMMANDER, R.ADMIN},
    "audit.verify": {R.ADMIN, R.COMMANDER},
    "workstream.create": {R.COMMANDER, R.ADMIN},
    "task.create": {R.ANALYST, R.COMMANDER, R.ADMIN},  # AGENT deliberately absent
    "task.update": {R.ANALYST, R.COMMANDER, R.ADMIN},
    "decision.record": {R.COMMANDER, R.ADMIN, R.APPROVER},  # humans only
    "handoff.initiate": {R.COMMANDER, R.ADMIN},
    "handoff.acknowledge": {R.COMMANDER, R.ADMIN},
    "agent.run": {R.ANALYST, R.COMMANDER, R.ADMIN},    
    "remediation.create": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},
    "remediation.assign": {R.COMMANDER, R.ADMIN},
    "remediation.assess": {R.ANALYST, R.COMMANDER, R.ADMIN},
    "remediation.update": {R.ANALYST, R.COMMANDER, R.ADMIN},  # owner-level work; AGENT deliberately absent
    "remediation.approve": {R.APPROVER, R.COMMANDER, R.ADMIN},
    "remediation.verify": {R.ANALYST, R.APPROVER, R.COMMANDER, R.ADMIN, R.AGENT},
    "remediation.close": {R.APPROVER, R.COMMANDER, R.ADMIN},
    "remediation.reopen": {R.COMMANDER, R.ADMIN},
    "remediation.sweep": {R.COMMANDER, R.ADMIN},
    "risk.accept": {R.APPROVER, R.COMMANDER, R.ADMIN},
    "risk.accept_critical": {R.ADMIN},
    "inspection.create": {R.COMMANDER, R.ADMIN},
    "inspection.run": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},  # read-only evaluation
    "inspection.complete": {R.ANALYST, R.COMMANDER, R.ADMIN},  # humans only
    "inspection.justify": {R.COMMANDER, R.ADMIN},
    "hunt.run": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},  # read-only search
    "hunt.confirm": {R.COMMANDER, R.ADMIN},
    "rca.write": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},
    "rca.review": {R.ANALYST, R.COMMANDER, R.ADMIN},
    "rca.approve": {R.COMMANDER, R.ADMIN},
    "report.read": {R.VIEWER, R.ANALYST, R.COMMANDER, R.APPROVER, R.ADMIN, R.AGENT, R.COMPLIANCE},
    "report.generate": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},
    "report.review": {R.ANALYST, R.COMMANDER, R.ADMIN, R.COMPLIANCE},
    "report.approve": {R.COMMANDER, R.ADMIN},
    "report.approve_regulatory": {R.COMPLIANCE},  # legal/privacy/compliance only; admins cannot
    "lesson.record": {R.ANALYST, R.COMMANDER, R.ADMIN},
    "improvement.suggest": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},
    "improvement.create": {R.COMMANDER, R.ADMIN},
    "improvement.update": {R.ANALYST, R.COMMANDER, R.ADMIN},
    "detection.read": {R.VIEWER, R.ANALYST, R.COMMANDER, R.APPROVER, R.ADMIN, R.AGENT, R.COMPLIANCE},
    "detection.write": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},  # rules, versions and tests are drafts; agents may author
    "detection.run_tests": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},  # read-only evaluation of synthetic events
    "detection.feedback": {R.ANALYST, R.COMMANDER, R.ADMIN},  # dispositions are human judgments
    "detection.telemetry": {R.ANALYST, R.COMMANDER, R.ADMIN},
    "detection.manage": {R.COMMANDER, R.ADMIN},  # retire rules, coverage targets
    "connector.read": {R.VIEWER, R.ANALYST, R.COMMANDER, R.APPROVER, R.ADMIN, R.AGENT, R.COMPLIANCE},  # configuration and health only
    "connector.manage": {R.ADMIN},  # create, enable, disable; agents never reach outbound integrations
    "connector.sync": {R.ANALYST, R.COMMANDER, R.ADMIN},  # outbound, read-only calls to the source system
    "telemetry.read": {R.ANALYST, R.COMMANDER, R.ADMIN, R.AGENT},  # raw telemetry is sensitive    
    "analytics.read": {R.ANALYST, R.COMMANDER, R.APPROVER, R.ADMIN, R.COMPLIANCE},    
}


def allowed(role: Role, permission: str) -> bool:
    return role in PERMISSIONS.get(permission, set())


def required_approvals(level: ActionLevel) -> int:
    return {ActionLevel.HUMAN_APPROVED: 1, ActionLevel.HIGH_IMPACT: 2}.get(level, 0)
