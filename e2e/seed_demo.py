"""Seeds a SYNTHETIC demo organization through the real services (no direct table writes) and writes user ids to JSON."""
import json
import sys

from app import coordination as co
from app import services as svc
from app.detection import service as ds
from app.db import SessionLocal
from app.domain.enums import ActionLevel, FindingKind, Role, Stage
from app.domain.severity import SeverityInputs
from app.models import Organization, User
import datetime as dt

TS = dt.datetime(2026, 11, 1, 12, 0, tzinfo=dt.timezone.utc)
SIGMA = """title: Admin sign-in from outside the corporate network
level: high
tags: [attack.t1078]
detection:
  selection:
    event.type: signin
    user.role|contains: admin
  filter_corp:
    src_ip|startswith: '10.'
  condition: selection and not filter_corp
"""
HIGH = SeverityInputs(business_impact=3, data_sensitivity=3, scope=2, privilege_level=3, threat_activity=3,
                      operational_disruption=2, continued_compromise_potential=3)


def main(out: str) -> None:
    with SessionLocal() as s:
        org = Organization(name="Acme (synthetic)")
        s.add(org)
        s.flush()
        users = {}
        for r in Role:
            u = User(org_id=org.id, email=f"{r.value}@acme.test", role=r.value)
            s.add(u)
            s.flush()
            users[r.value] = u
        c2 = User(org_id=org.id, email="commander2@acme.test", role=Role.COMMANDER.value)
        s.add(c2)
        s.commit()
        an, cmd, ap, ag = users["analyst"], users["incident_commander"], users["approver"], users["agent"]
        inc = svc.create_incident(s, an, "Synthetic: suspected admin account takeover", "identity", synthetic=True)
        svc.assign_commander(s, cmd, inc.id, cmd.id)
        svc.assess_severity(s, an, inc.id, HIGH)
        ev = []
        for src, eid in (("okta", "o1"), ("cloudtrail", "c1")):
            ev.append(svc.add_evidence(s, an, inc.id, source_system=src, source_event_id=eid, event_type="auth.anomaly",
                                       affected_entity="user:jdoe", event_ts=TS, raw={"src": src}, raw_ref=f"{src}://{eid}", synthetic=True))
        svc.add_finding(s, an, inc.id, FindingKind.CORROBORATED, "jdoe active from two independent sources", [e.id for e in ev])
        for who, st in ((an, Stage.TRIAGE), (cmd, Stage.DECLARED), (cmd, Stage.INVESTIGATING)):
            svc.transition(s, who, inc.id, st)
        svc.request_action(s, ag, inc.id, kind="revoke_sessions", level=ActionLevel.HUMAN_APPROVED, params={"user": "jdoe"},
                           idempotency_key="e2e-seed", rationale="two-source corroboration")
        co.initiate_handoff(s, cmd, inc.id, c2.id, "end of shift")
        # detection engineering: a draft rule with tests that have NOT been run, a degraded source, and a coverage target
        ds.upsert_telemetry(s, an, "okta", "identity", "degraded", "tenant sync lagging")
        rule, _ = ds.create_rule(s, an, "e2e-admin-signin", "sigma", "identity", SIGMA, {"telemetry_sources": ["okta"]})
        ds.add_test(s, an, rule.id, "outside corp network", "positive", {"event.type": "signin", "user.role": "global-admin", "src_ip": "203.0.113.5"})
        ds.add_test(s, an, rule.id, "corp network is filtered", "negative", {"event.type": "signin", "user.role": "global-admin", "src_ip": "10.0.0.7"})
        ds.add_target(s, cmd, "identity", "T1078", 1, "privileged account abuse")      
        ids = {r: str(u.id) for r, u in users.items()}
        ids.update({"commander2": str(c2.id), "incident_id": str(inc.id)})
        json.dump(ids, open(out, "w"))


if __name__ == "__main__":
    main(sys.argv[1])
