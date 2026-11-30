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
| Alembic migration 0001 | Verified on SQLite only |
| Execution adapter | SIMULATED dry-run only |
| Auth | SIMULATED (X-User-Id header, dev mode) |
| DB-level append-only triggers, Postgres RLS, PostgreSQL run | Planned / not verified here |
| OIDC, org-level severity config, formal handoffs, workstreams/tasks, decisions table | Planned |
| LangGraph agents, orchestrator, prompt-injection defenses | Planned (next increment) |
| Detection engineering, connectors, post-incident engine, reports, frontend, Helm/K8s, OTel | Planned |

## Known limitations
- Audit chain append is not serialized under concurrent writers; add per-org advisory lock on Postgres.
- Raw-SQL tampering is detected (evidence hash, audit chain) but not prevented until DB triggers land.
- Post-execution verification of actions is not implemented (audit record notes it as PLANNED).
