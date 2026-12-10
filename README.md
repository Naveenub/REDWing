# REDWing — AI Incident Commander

Release 1, increment 1: backend governance core. Greenfield. Python / FastAPI / SQLAlchemy / Alembic.

## 1. Vision and scope

REDWing is intended to become an operational command layer between security telemetry, responders and stakeholders: it tracks an incident from alert to closure and keeps the evidence, decisions, approvals and follow-up actions that justify each step. It supports an authorized human Incident Commander and does not replace one. Every material decision, approval and state change is made by a named human and recorded.

What exists today is a **governance and records backend**, not an autonomous responder. It has no alert ingestion, no connectors to SIEM/EDR/cloud/identity systems, no LLM, no playbooks, no live notifications and no frontend. The agents are deterministic simulations behind a real orchestrator and permission boundary (see section 3).

Scope against the 15 duties in the product brief. States use one vocabulary: **Implemented** (working, tested), **Partial** (some of the duty works, gaps named), **Simulated** (rule-based stand-in, no model or live system), **Planned** (no working code).

| # | Duty | State | What exists today |
|---|---|---|---|
| 1 | Understand incoming security alerts | Planned | Evidence is added through the API by a user. No alert intake, parsing or alert-to-incident path. Evidence text is screened for instruction-like content |
| 2 | Correlate evidence across security systems | Simulated | Rule-based agent marks an entity corroborated when 2+ source systems report it; hunting searches ingested evidence by indicator equality/substring. No connectors, no model-driven correlation |
| 3 | Create and classify incidents | Partial | Humans create incidents with a category and move them through the lifecycle. No automatic creation or classification from alerts |
| 4 | Establish severity, scope and response objectives | Partial | Configurable severity model with floors, no auto-downgrade and audited override. Scope (affected systems/accounts) and response objectives are not recorded as incident fields; workstreams carry an objective |
| 5 | Separate confirmed facts from assumptions and hypotheses | Implemented | Finding kinds enforced; confirmed/corroborated need cited evidence; agents cannot assert confirmed |
| 6 | Assign investigation workstreams and owners | Implemented | Workstreams and tasks require a human owner. The command agent only recommends workstreams |
| 7 | Recommend containment and recovery strategies | Partial | Containment: rule-based recommendations per corroborated entity (simulated agent), each needing human approval. Recovery recommendations are not generated |
| 8 | Track decisions, approvals, actions and outcomes | Implemented | Append-only decisions, approvals with dual authorization for level 3, hash-chained audit. Action execution is a simulated dry run and post-execution verification is not implemented |
| 9 | Coordinate responders across teams and time zones | Partial | Handoff snapshots with named-incoming-commander acknowledgement and history. No notification delivery, stakeholder directory or escalation contacts |
| 10 | Maintain a continuously updated incident timeline | Partial | Lifecycle transition history, attack timeline from evidence-carried ATT&CK tags and report milestones. No unified live timeline of all incident events |
| 11 | Generate stakeholder communications | Partial | Executive, technical, forensic, PIR, management-action and regulatory-impact reports from persisted records. No interim status updates, notifications or model-drafted messages |
| 12 | Identify telemetry and detection gaps | Partial | Unverified inspection checks become telemetry-gap actions; RCA records detection-gap causes; analytics counts them. No detection inventory, coverage matrix or rule testing |
| 13 | Generate post-incident reviews | Implemented | PIR built only from recorded data, with missing information listed. RCA is human-authored and validated, not model-generated |
| 14 | Track remediation actions through completion | Implemented | Findings become actions; implemented, verified and closed are separate states with independent verification, risk acceptance and overdue escalation |
| 15 | Improve readiness through exercises and validated playbooks | Planned | No playbook or exercise records. "playbook" and "exercise" exist only as improvement-type labels in lessons learned |

Five duties are Implemented, eight Partial or Simulated, two Planned. Section 3 gives the capability-level status.

## 2. Design principles

Each principle is listed with the mechanism that enforces it today. Where enforcement is incomplete, that is stated.

| Principle | Enforced by | Gaps |
|---|---|---|
| Evidence before conclusions | Confirmed and corroborated findings require evidence ids; corroborated needs 2 sources; reports tag every item fact / corroborated / hypothesis / unknown | Source independence is judged by source-system name only |
| Human accountability | Tasks, decisions, approvals, verification and closure are human-only; agents cannot approve, execute or change stage; no self-approval; every incident needs a commander and a severity to be declared | Handoff snapshots omit several records (see section 4) |
| Default-deny, least privilege | RBAC denies unless granted and audits denials; agents get a per-agent tool allowlist with action levels fixed in code | Auth is a simulated header in dev mode; OIDC is Planned |
| Graded actions | Levels 0-3; approval expiry; idempotency keys; dual authorization and a rollback plan for level 3; agents cannot request level 3 | Execution is a simulated dry run; post-execution verification is not implemented |
| Immutable, attributable history | Hash-chained audit log per org with verify endpoint; evidence stored with SHA-256 and append-only at the ORM layer | Not enforced at database level (triggers Planned); chain append is not serialized under concurrent writers |
| Untrusted input stays data | Heuristic injection screen withholds suspect text from agents; tainted evidence cannot corroborate or justify actions; agent output is schema-validated (extra fields rejected) | Screening is heuristic; the guarantee is the capability boundary, tested only against simulated backends, not a real LLM |
| Never fabricate | Reports are built from persisted rows and list gaps as missing_information; "data exposure confirmed" requires an evidence-cited human determination; regulatory reports flag potential obligations and make no determination | Business and customer impact are not modeled |
| Honest labelling | Implemented / Simulated / Planned / Unsupported used in this README, in code docstrings and on synthetic data (`is_synthetic`) | No labelling mechanism yet in a UI, which does not exist |
| Read-only integrations by default, preserve forensic evidence | Evidence is canonicalized and never edited in place | No integrations exist; the platform does not collect or preserve evidence itself |

## Run
    # API
    pip install -e ".[dev]"
    pytest -q
    alembic upgrade head
    python -m app.cli          # SYNTHETIC seed; prints X-User-Id per role
    uvicorn app.api.main:app
    # or: docker compose up --build

## Connectors
    IC_CONNECTOR_ALLOWED_HOSTS=acme.okta.com    # live connectors are default-deny; list every host explicitly
    REDWING_SECRET_OKTA_PROD=<token>            # the connector stores only the reference name "okta-prod"
Fixture-mode connectors need no configuration and replay SYNTHETIC samples.

## 3. Web UI
    cd frontend && npm ci && npm run dev        # http://localhost:3000, proxies /api/* to REDWING_API_URL (default http://127.0.0.1:8000)
    npm run typecheck && npm test               # 54 component/contract tests
    python -m app.cli export-contracts          # regenerate UI permission/lifecycle mirrors after changing authz or lifecycle rules
    python e2e/run_e2e.py                       # real API + built UI + headless Chromium + axe scans (needs: pip install playwright; npm run build)
Sign in with a user id printed by `python -m app.cli` (SIMULATED auth; every page says so).

## 4. Status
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
| Web UI (Next.js 16 / React 19 / TypeScript / Tailwind 4): Command Center, incident workspace (12 tabs), post-incident analytics; same-origin `/api` proxy, no CORS surface | Implemented; 54 component tests, real-browser E2E against the live API |
| UI permission hints generated from the backend rules; a backend test fails if they drift | Implemented, tested |
| Accessibility: skip link, labelled forms, roving-focus tabs, text-carrying badges; axe-core (WCAG 2.0/2.1 A+AA) clean on login, command center, incident overview, containment, analytics | Verified in E2E |
| Detection engineering: versioned rule inventory (Sigma, YARA, SIEM-query, cloud-native), immutable versions, content hashes, MITRE mapping, telemetry-source registry | Implemented, tested |
| Rule validation: a Sigma-subset engine (no user regex, linear-time matching) runs synthetic positive/negative tests; `validated` is derived only from a passing run of the current version covering every current test; edits, new tests or failures invalidate it; regressions against the previous version are reported | Implemented, tested |
| Synthetic test generation: candidate positive/negative events, each verified by the evaluator before it is offered | Implemented, tested |
| YARA, SIEM-query and cloud-native rules, and Sigma using regex/aggregation/timeframe/correlation | Inventoried and versioned; can never be validated here (reported as untestable) |
| Coverage matrix over the eight domains: effective coverage needs a validated rule AND every declared telemetry source marked active; gaps come from coverage targets and techniques observed in incidents, with reasons | Implemented, tested |
| False-positive tracking, alert quality (no rate claimed below 10 decided alerts), false-negative analysis of missed detections, evidence-based improvement recommendations | Implemented, tested |
| Detection engineering UI (coverage matrix, rule inventory and details, telemetry registry, recommendations) | Implemented; component tests and real-browser E2E |
| Connector framework: typed adapters, transport abstraction, per-event normalization with source event ids, append-only telemetry store with SHA-256, dedupe, per-page checkpoint/resume, cursor-loop detection, page/event caps | Implemented, tested |
| Connector safety: credentials are never stored (only a secret *reference*, resolved from `REDWING_SECRET_<REF>` at call time), output redaction, default-deny live hosts (`IC_CONNECTOR_ALLOWED_HOSTS`), https only, redirects refused, response size cap, agents cannot trigger outbound calls | Implemented, tested (a test scans every table for the secret) |
| Connector reliability: error taxonomy, exponential backoff with jitter, `Retry-After` / `X-Rate-Limit-Reset`, token-bucket rate limiting, health (healthy/degraded/stale/failing/disabled/never_run) with telemetry-registry hints | Implemented, tested |
| Connector tests: a contract-check harness per adapter (parsing, normalization, malformed events, determinism, safety) exposed as a self-test | Implemented; proves fixture conformance only |
| Adapters: Okta System Log (live HTTP path), AWS CloudTrail, Microsoft Defender alerts, Elastic Security alerts (fixtures) | Okta live path exercised only against a local test double; others SIMULATED with SYNTHETIC fixtures; none validated against a real tenant |
| Alert -> incident (alert_received, severity unassessed, alert attached as first evidence, re-delivery refused) and telemetry -> evidence attach with identical hash | Implemented, tested |
| Integrations UI (connectors, health, sync, self-test, runs, telemetry browser, create incident) | Implemented; component tests and real-browser E2E |
| Alembic migrations 0001-0007 | Verified on SQLite only |
| Execution adapter | SIMULATED dry-run only |
| Auth | SIMULATED (X-User-Id header, dev mode) |
| DB-level append-only triggers, Postgres RLS, PostgreSQL run, Docker build | Planned / not verified here |
| OIDC, org-level severity config, agent conflict preservation, outstanding-risk/milestone/escalation-contact records | Planned |
| Live connectors for CloudTrail (SigV4), Defender (OAuth2) and Elastic; adapters for Sentinel, Splunk, CrowdStrike, SentinelOne, Entra, GuardDuty, Falco, Jira, ServiceNow, Slack, Teams; scheduled syncs; Vault/KMS secret store; telemetry retention; hunting over ingested telemetry; rule deployment to a SIEM, YARA and SIEM-query execution engines, playbooks (backend and UI), automated verification checks, OIDC, UI forms for plan approval / verification / risk acceptance / RCA authoring / improvement adoption / evidence ingestion / coverage targets / alert feedback, Helm/K8s, OTel | Planned |

## 5. Known limitations
- No real security system is connected. Fixtures are SYNTHETIC samples shaped after vendor documentation as understood; none was captured from a real system and none of the schemas was validated against a live API. Treat each adapter as a hypothesis to verify before production.
- Syncs run inline in the request that triggers them and are not scheduled. Secrets come from environment variables only.
- Residual threat hunting still searches incident evidence, not the ingested telemetry store.
- Telemetry has no retention or purge policy yet.
- The UI covers read views plus the main command actions (lifecycle, severity, findings, approvals, workstreams, decisions, handoffs, reports, lessons). Plan approval, verification, risk acceptance, RCA authoring and improvement adoption are API-only for now.
- The playbooks page states that it is not implemented; there is no backend for it and no mock data.
- Detection rules are never deployed anywhere: the platform inventories, versions and tests them. Telemetry status is asserted by a person, not measured; the registry also shows how many incident events each source has contributed, as context only.
- Only a safe Sigma subset is executable (contains/startswith/endswith/all, wildcards, null, and/or/not, `1 of`/`all of`). Alert feedback and coverage-target entry are API-only for now.
- UI authorization hints are generated from the server table; the server remains the only authority and its refusals are shown verbatim.
- Frontend Docker image, compose `web` service and the GitHub Actions jobs were written but not executed here; the build, tests and E2E were run locally.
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
