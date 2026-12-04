# REDWing — AI Incident Commander

Release 1, increment 1: backend governance core. Greenfield. Python / FastAPI / SQLAlchemy / Alembic.

## Run
    pip install -e ".[dev]"
    pytest -q
    alembic upgrade head
    python -m app.cli          # SYNTHETIC seed; prints X-User-Id per role
    uvicorn app.api.main:app
    # or: docker compose up --build

## Status
| Capability | State |
|---|---|
| Lifecycle state machine + guards (declare, containing, closure checklist 25.10) | Implemented, tested |
| Severity model (configurable weights, floors, no auto-downgrade, override w/ reason) | Implemented, tested |
| Evidence: canonical raw + SHA-256, append-only (ORM), verify, tamper detection | Implemented, tested |
| Findings: confirmed/corroborated require evidence; corroborated needs 2 sources | Implemented, tested |
| RBAC, default-deny, denials audited | Implemented, tested |
| Action governance L0-L3: approvals, dual auth L3, expiry, idempotency, no self/agent approval | Implemented, tested |
| Hash-chained audit log per org + verify endpoint | Implemented, tested |
| Tenant isolation (application layer: org filter on every query) | Implemented, tested |
| Workstreams, tasks (human owners only), decisions (append-only, human only) | Implemented, tested |
| Handoffs: snapshot from persisted data, named-incoming-commander acknowledgement, history, no side-door transfer | Implemented, tested |
| Typed agent state (RunState), Section 16 Recommendation contract, strict schemas (extra fields rejected) | Implemented, tested |
| LangGraph orchestrator: step budget, per-call timeout, bounded retries + backoff, loop detection, dead-letter, idempotent step cache | Implemented, tested |
| Agent tool boundary: per-agent allowlist, fixed action levels, no approve/execute/transition tools, agents cannot assert CONFIRMED | Implemented, tested |
| Prompt-injection controls: heuristic screen, text withheld from agents, tainted evidence cannot corroborate or justify actions, output validators | Implemented, tested against simulated backends |
| Agent backend | SIMULATED deterministic rules only. LLM backend is an unimplemented stub |
| Remediation engine: findings -> actions (material only, idempotent, provisional priority), 12 categories, scored priority  floors, tiered roadmap | Implemented, tested |
| Remediation lifecycle: plan approval for critical/high, dependency DAG, implemented != verified != closed, owner cannot verify/close | Implemented, tested |
| Verification: independent verifier, passing checks cite post-implementation evidence the owner did not supply, failure reopens + escalates, append-only attempt log | Implemented, tested |
| Risk acceptance: owner, justification, compensating controls, review date <= 365d, admin-only for critical, expiry sweep reopens | Implemented, tested |
| Overdue escalation (audited, 24h cooldown), closure guard for unowned/undated critical actions, metrics from persisted rows | Implemented, tested |
| Post-incident inspection: 7 categories / 47 catalogued checks, pass only on fresh positive telemetry (absence = inconclusive), residual risks, humans-only completion, approved-incompleteness path | Implemented, tested |
| Inspection findings -> remediation actions (failed = category action, unverified = telemetry-gap action), idempotent; closure checklist item gated on inspections | Implemented, tested |
| Residual threat hunting: retrospective window, org-scoped IOC search, baseline vs additional hits (other incident / new entity / after containment), declared-source coverage, four evidence-based assessments, human-only confirmation that reopens closed incidents | Implemented, tested |
| Root cause analysis: typed causes (root / contributing / trigger / detection gap / response gap / unconfirmed), correlation never accepted as cause, evidence-bound MITRE tags, Five Whys, attack chain, competing hypotheses, versioned and immutable after review, author-independent review/approval | Implemented, tested |
| Attack timeline from evidence-carried ATT&CK tags | Implemented, tested |
| Reporting engine: executive, technical, forensic, PIR, management-action and regulatory-impact reports built only from persisted records; every item tagged fact / corroborated / hypothesis / unknown; gaps listed as missing_information; evidence integrity re-verified at generation | Implemented, tested |
| Report governance: draft -> reviewed -> approved, author-independent review and approval, immutable after review (revision = new version), regulatory reports approvable only by the compliance_legal role | Implemented, tested |
| Exports: Markdown, JSON, PDF (plain-text layout), CSV action register; each carries incident id, version, timestamp, author, approval status, source refs, revision trail | Implemented, tested |
| Data-exposure wording: "confirmed" only from an evidence-cited human determination; regulatory report flags potential obligations for review and states no determination or notification was made | Implemented, tested |
| Lessons learned: recorded observations feed the PIR; improvements need a human owner, priority, target date and valid source refs; suggestions computed from recorded signals (never written by agents); recurrence tracked across incidents | Implemented, tested |
| Post-incident analytics feed (incidents closed/reopened, inspections, corrective actions, recurring root causes, detection gaps, repeat-incident trends) with synthetic labelling | Implemented, tested (API only) |
| Alembic migrations 0001-0005 | Verified on SQLite only |
| Execution adapter | SIMULATED dry-run only |
| Auth | SIMULATED (X-User-Id header, dev mode) |
| DB-level append-only triggers, Postgres RLS, PostgreSQL run, Docker build | Planned / not verified here |
| OIDC, org-level severity config, agent conflict preservation, outstanding-risk/milestone/escalation-contact records | Planned |
| Detection engineering, connectors, automated verification checks, frontend (command center, incident workspace, post-incident analytics dashboard), frontend, Helm/K8s, OTel | Planned |

## Known limitations
- Business impact, customer impact, affected jurisdictions and data-subject counts are not modeled; reports list them under missing_information instead of guessing.
- Reports describe the platform's records; PDF export is a plain text layout, not a designed document.
- The compliance_legal role is the only approver of regulatory reports; no notification or filing capability exists by design.
- Inspections evaluate telemetry already recorded as evidence (`inspect.<category>.<check>.pass|fail`); the platform does not itself inspect cloud, identity or endpoint systems until connectors exist.
- Hunting matches indicators by entity equality or substring over evidence ingested into this platform only; obfuscated indicators and un-ingested telemetry are not covered, and every run lists these limitations.
- The RCA is authored and validated, not auto-generated; no model proposes causes in this release.
- One inspection satisfies the closure gate; scope adequacy is the commander's judgement.
- Escalation is recorded (audit + counters) but no notification is delivered; stakeholder directory is planned.
- Auto-generated actions carry a provisional priority (never CRITICAL) until a human assesses factors.
- Verification checks are recorded results with cited evidence; the platform does not itself run the checks.
- Injection screening is heuristic and can miss novel phrasing or flag benign text. The guarantee is the capability boundary: agents can only propose, validators gate proposals, and every level 2+ action still needs human approval. It has been tested against simulated compromised backends, not a real LLM.
- Handoff snapshots omit outstanding risks, next milestones, next stakeholder update and escalation contacts (listed in `not_recorded` on each snapshot) until those records are modeled.
- Audit chain append is not serialized under concurrent writers; add per-org advisory lock on Postgres.
- Raw-SQL tampering is detected (evidence hash, audit chain) but not prevented until DB triggers land.
- Post-execution verification of actions is not implemented (audit record notes it as PLANNED).
