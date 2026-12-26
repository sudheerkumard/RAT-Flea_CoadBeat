# Architecture — RAT Flea CoadBeat

## 1. High-level architecture

```
+----------------------------- Browser (React 18 + TS + Tailwind) -----------------------------+
| 24 console modules | global search | theme | demo role switch | report download (blob)     |
+-------------------------------------------|------------------------------------------------+
                                            | HTTPS /api/v1 (Bearer JWT)
                                  +---------v----------+
                                  |  Reverse proxy     |  nginx (Docker) or Vite preview proxy
                                  +---------+----------+
                                            |
+-------------------------------------------v----------------------------------------------------+
| FastAPI application (backend/app)                                                             |
|                                                                                               |
|  Middleware: CORS (allow-list), body-size cap (2 MB), security headers, error handler        |
|                                                                                               |
|  API routers (/api/v1):                                                                       |
|   routes_auth       auth, session, dashboard                                                  |
|   routes_inventory  assets, findings, risk policy, validations                               |
|   routes_actions    workflows, proposals, approvals, pull requests, policy, kill switch       |
|   routes_intel      graph, attack paths, cloud, appsec, supply chain, threat models, AI      |
|   routes_governance alerts, investigation, containment, compliance, exceptions                |
|   routes_platform   agents, agent runs, integrations, reports, audit, admin, search           |
|                                                                                               |
|  Dependencies (api/deps.py): get_current_user (JWT), require_perm, owned_or_404, get_tenant   |
|                                                                                               |
|  Engines (deterministic, pure):                                                               |
|   risk_engine.py   7-dimension weighted risk, bands, missing defaults, false-positive override|
|   policy_engine.py four autonomy modes, mandatory gates, execution window, blast radius       |
|   audit.py         append-only SHA-256 hash chain, verify_chain                               |
|   intel.py         bundled CVE snapshot and deterministic enrichment                          |
|                                                                                               |
|  Services:                                                                                    |
|   workspace.py     fixture workspace, checks, trusted templates, diff/apply, sandbox, tests   |
|   workflow.py      12-stage persistent state machine, approvals, implement, verify, rollback  |
|   graph.py         provenance edges, path tracing, blast radius                               |
|   threat_model.py  deterministic STRIDE + ATT&CK + OWASP analysis                             |
|   supply_chain.py  SBOM, licences, dependency correlation, release gate                       |
|   dashboard.py     tenant metrics from stored records                                         |
|   reports.py       typed section model -> PDF/HTML/CSV/JSON/SARIF                             |
|   settings_service.py tenant policy defaults, rescoring                                       |
|   seed.py          idempotent synthetic demo tenant                                           |
|                                                                                               |
|  Persistence: SQLAlchemy 2 ORM. SQLite (lightweight local) or PostgreSQL via env URL.         |
|  Files: report artifacts (PDF) and disposable workspaces under COADBEAT_DATA_DIR.             |
+-----------------------------------------------------------------------------------------------+
```

### Target profile services (not wired in this build)

The target production profile names PostgreSQL + pgvector, Redis and S3-compatible object
storage. This build uses PostgreSQL (or SQLite) for relational data and the local filesystem for
reports and workspaces. Redis, pgvector embeddings and S3 are **not** used by the code. The
service boundaries (workflow service functions, report download) are small enough to add a
queue adapter or object-storage adapter without changing the API.

## 2. Low-level design

### 2.1 Request path

1. Client sends `Authorization: Bearer <JWT>` (HS256, claims `sub`, `tid`, `role`, `iat`, `exp`, `iss=rat-flea-coadbeat`).
2. `get_current_user` decodes the token, loads the user, rejects inactive users or tenant mismatch, and stores `tenant_id` on request state.
3. `require_perm(permission)` checks the role's fixed permission set from `permissions.py`.
4. Resource helpers load by ID and verify `tenant_id`; mismatch is reported as 404 to avoid leaking existence.
5. Mutations add an `AuditEvent` (hash-chained) and commit in the same transaction as the change.

### 2.2 Risk model (`risk_engine.py`)

Seven dimensions, each 0–100, weighted: technical severity 15%, exploit likelihood 15%,
exposure/reachability 15%, asset criticality 15%, business/impact 15%, validation evidence 15%,
residual control weakness 10%. Score = weighted sum / weight sum. Missing inputs use
`missing_default` (50) and raise uncertainty by 9 points each (plus 8 when not tested), capped at 80.
Only `validation_status == "false_positive"` overrides the score to 0. Every assessment stores
dimensions, rationale entries (score, weight, contribution, missing flag, reason), policy version,
confidence and uncertainty. Historical assessments are never overwritten.

### 2.3 Policy engine (`policy_engine.py`)

`evaluate_action(policy, action, asset_id, risk_score, blast_radius, sandbox_passed, has_approval)`
returns `allowed`, `requires_approval`, `reasons`, `checks`. Order of checks:

1. Kill switch → deny everything.
2. Prohibited action → deny.
3. Asset outside `authorized_assets` → deny.
4. Unknown action not in allowed list (and not read) → deny.
5. Learn mode with a non-read action → deny.
6. Execute/contain action with blast radius above limit → deny.
7. Read/sandbox/draft actions → allow.
8. Containment: requires `controlled_response`, approval, and never auto-executes.
9. Apply/execute: requires sandbox pass; approval required unless `enforce` mode, risk at or below threshold, sandbox passed, and current UTC time inside the execution window.

### 2.4 Workflow state machine (`workflow.py`)

Stages: `discover_context → enrich → risk → validate → propose → policy_check → sandbox_test →
draft_pr → approval → implement → verify → evidence`.

Statuses: `running`, `awaiting_approval`, `awaiting_implementation`, `awaiting_verification`,
`completed`, `rejected`, `blocked`, `failed`. Every stage transition is written to
`WorkflowRun.stages` before the next stage. Agent runs are recorded in `AgentRun`. Starting a
workflow with an existing idempotency key returns the original run. Implementation requires an
approved approval record; verification reruns checks and regression tests on a disposable copy of
the implemented workspace; closure sets `resolved`, `residual_risk`, timing fields and evidence.
Rollback restores the pre-change edits from the recorded rollback edits. Verified closures (and
closed false positives) cannot be rolled back or re-validated; a returning condition needs a new finding.

### 2.5 Sandbox and workspace (`workspace.py`)

The authorised workspace is a synthetic payments service (`backend/fixtures/workspace`) copied to
`COADBEAT_DATA_DIR/workspaces/<tenant>/sample-app`. Remediations come from a fixed template
catalogue keyed by `remediation_key`; no model generates commands. Edits are literal
find/replace operations on known files. Sandbox and regression tests copy the workspace into a
temporary directory, apply edits, run `python -I test_app.py <scope>` with a minimal environment
(no proxy variables), capture output, and delete the copy. Isolation is process-level for
trusted synthetic tests; it is not a hostile-code security boundary. Manual-plan findings
(cloud configuration) produce a non-auto-testable proposal and are applied as recorded evidence.

### 2.6 Knowledge graph (`graph.py`)

Edges are rebuilt from tenant records and stored in `graph_edges` with `origin` (`observed`,
`derived`, `inferred`), `source` system, `confidence` and timestamp. Attack paths trace from
`internet → exposes` and from `identity → can_access` edges across `network_path` hops (depth ≤ 3)
to findings, collecting blast radius assets, data classes and business processes.

### 2.7 Reports (`reports.py`)

Each report type builds a typed content model (`key_values`, `table`, `bullets`, `findings`,
`text`). Renderers produce JSON, HTML (printable), CSV (findings or largest table), SARIF 2.1.0
(false positives excluded, resolved findings suppressed with justification) and PDF via ReportLab.
PDF files are written under `COADBEAT_DATA_DIR/reports/<tenant>` and download paths are validated
to be inside that directory. Lists never return stored report content or file paths.

### 2.8 Audit (`audit.py`)

Each event stores `prev_hash` and `hash = SHA-256(prev_hash | tenant | actor | role | action |
resource | summary | canonical metadata | created_at)`. The previous hash is the last event's
hash for the tenant (or `GENESIS`). `verify_chain` recomputes every hash in order. There is no
update or delete route.

## 3. Security boundaries

| Boundary | Control |
| --- | --- |
| Internet → API | Reverse proxy terminates TLS; rate limiting and WAF are deployment responsibilities not included in this build |
| API → data | Tenant filter on every query; tokens carry `tid` and are rejected when the user's tenant does not match |
| Agent → action | Agents are code-level functions; they have no credentials, no policy API and permission lists that never include approval, policy or wildcard grants |
| Proposal → change | Sandbox must pass, then a different human (Remediation Approver) must approve; the requester cannot approve |
| Change → closure | Verification reruns the checks and regression tests; closure only after pass |
| Containment | Only in `controlled_response`, only playbook actions, always approval-gated, demo-only execution on demo tenants; live tenants get 409 and must execute in their own tooling |
| Secrets | Environment variables only. `GET /integrations` returns variable names and whether they are set, never values |
| Files | Report paths validated to be inside the report root; workspace copies confined to the data dir and temp dirs and removed after tests |
| LLM | No model provider is called anywhere in this build |

## 4. Deployment views

- **Local**: SQLite in `backend/data`, uvicorn on 127.0.0.1:8000, Vite preview on 127.0.0.1:4173.
- **Compose**: PostgreSQL 16 (pgvector image), backend, nginx frontend; entrypoint runs `alembic upgrade head`.
- **Kubernetes**: Helm chart with deployments, services, PVC, Secret, optional ingress and network policies.
- **Observability**: structured application logs. OpenTelemetry/Prometheus/Grafana are target-profile items and are not instrumented in this build.
