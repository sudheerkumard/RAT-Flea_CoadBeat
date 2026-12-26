# Production readiness assessment

Assessment date: 2026-12-24. Scope: this repository at version 0.1.0.

## Overall status

**Ready for: local demonstration, design review and controlled pilots on synthetic or
non-production data.**  
**Not yet ready for: production tenant data, live remediation, regulated audit reliance, or
untrusted code execution.**

The core platform logic is implemented and covered by automated tests. The items that separate it
from production are integrations, identity federation, operational hardening and scale-out.

## Verified in this build

| Area | Evidence |
| --- | --- |
| Backend API | 62 OpenAPI paths; smoke run across all GET routes returned 200 |
| Automated tests | `pytest`: 21 passed (auth, RBAC, tenancy, risk model, policy gates, workflow, rejection, false positive, kill switch, policy immutability, exceptions, containment, reports ×11 types and 5 formats, audit tamper detection, agent permissions, integration honesty, threat model/AI determinism) |
| Frontend build | `tsc -b` strict passes; Vite production build passes; 25 routes render in browser smoke checks (dashboard, findings, remediation, attack paths) |
| Database migration | Alembic initial migration generated from metadata and applied to a clean SQLite database; `alembic current` reports head |
| PDF generation | ReportLab produces a valid `%PDF-` file; download returns `application/pdf` |
| Compose / Helm / Terraform | Docker images build and `docker compose up -d --build` starts `db`, `backend` and `frontend`. All three services report healthy. `/health`, `/` and `/api/v1/auth/config` through the frontend return 200. Helm was not rendered. Terraform is a reference outline and was not planned or applied. |
| SBOM | `docs/sbom/coadbeat-sbom.json` generated from installed Python and locked npm direct dependencies (27 components) |

## Not verified

- Helm template rendering or installation (`helm lint`/`helm template` not run).
- PostgreSQL runtime behaviour beyond migration head and health checks (tests run on SQLite).
- Restore from backup.
- Load, performance and soak testing.
- Browser end-to-end tests across every module at multiple breakpoints (spot checks only, see README).
- Accessibility audit and penetration test.

## Gap register (to close before production)

| # | Gap | Risk if unaddressed | Recommended approach | Priority |
| --- | --- | --- | --- | --- |
| G-1 | No live connectors (scanners, cloud, source control, SIEM, ticketing) | Platform only works on imported/demo data | Implement connectors against `docs/CONNECTOR_SDK.md`, one at a time with contract tests and read-only scopes | P0 for real data |
| G-2 | No SSO (OIDC/SAML); local passwords only; no password change/reset flow | Weak identity lifecycle for enterprise | Add OIDC/SAML with role mapping; add password reset and MFA | P0 |
| G-3 | No login rate limiting or lockout in the app | Credential stuffing | Rate limit at proxy plus account lockout/backoff in the API | P0 |
| G-4 | Audit chain is only in the application database | DB administrator could rewrite history | Stream events to WORM storage or SIEM; add scheduled verification alerts | P0 |
| G-5 | No object storage for reports/workspaces; local filesystem only | Does not scale across replicas; backup depends on volume | Add S3-compatible storage adapter with server-side keys and lifecycle policy (update Helm `persistence`) | P1 |
| G-6 | Synchronous workflows and report generation; no queue/worker | Request timeouts at volume; no retry durability beyond run records | Add Redis/Celery (or equivalent) worker calling the same service functions; keep stage persistence | P1 |
| G-7 | No observability instrumentation (OpenTelemetry, Prometheus, Grafana) | Blind operations | Instrument requests, workflow stages, report jobs; ship metrics and dashboards | P1 |
| G-8 | Redis, pgvector and S3 named in target profile are not used | Expectation mismatch | Either implement semantic search with pgvector or remove from the profile claims | P1 |
| G-9 | Containment is demo-only; no write-capable response connector | No automated containment on live systems | Build a dedicated write-scoped SOAR/cloud connector with dual approval and explicit blast-radius confirmation | P1 |
| G-10 | Approval binding compares display names, not user IDs | Name collision could weaken separation of duties | Store requester/approver user IDs on proposals, approvals and exceptions | P1 |
| G-11 | Sandbox is process-level for trusted synthetic tests | Untrusted templates could harm host | Run sandbox and regression tests in a disposable container/VM with no credentials and network blocked | P1 |
| G-12 | PostgreSQL Row-Level Security not enabled | Single layer of tenant isolation | Add RLS policies keyed by tenant session variable as defence in depth | P2 |
| G-13 | CSV export not protected against formula injection | Risk when exports are opened in spreadsheets | Prefix leading `= + - @` values or document the risk | P2 |
| G-14 | No retention/deletion policy for reports, workspaces, audit and agent runs | Unbounded data growth, privacy exposure | Define per-tenant retention jobs and legal hold | P2 |
| G-15 | Frontend bundle single chunk (~775 kB) | Slower first load | Route-level code splitting | P3 |
| G-16 | Python dependencies not hash-pinned; images not signed | Supply-chain risk | Lock file with hashes, image signing/attestation in CI | P2 |
| G-17 | No restore drill or HA database | Recovery uncertainty | Documented backup exists; run restore drills; use managed PostgreSQL with PITR | P1 |
| G-18 | Terraform outline lacks EKS module credentials wiring and has never been planned | Unvalidated deployment | Complete modules in a sandbox account with `terraform plan` review | P2 |
| G-19 | No LLM provider integration; explanations are template text | Product expectation mismatch | Keep deterministic engines; add optional phrasing layer under agent constraints if needed | P3 |
| G-20 | Demo role switching and demo login exist when demo mode is on | Misuse if enabled in production | Already gated; enforce `COADBEAT_DEMO_MODE=false` in production deploy templates and verify | P0 |

## Security posture summary

- Strong: tenant scoping in application queries (tested), fixed RBAC, separation of duties (tested), immutable mandatory policy rules, approval-gated implementation, verification before closure, kill switch, hash-chained audit, no auto-merge path, no LLM attack surface, honest integration state, production requires JWT secret.
- Needs work: identity lifecycle and SSO, login throttling, audit externalisation, secrets management beyond env vars (acceptable with a secret manager), rate limiting, containerised sandbox, object storage, observability.

## Recommended path to production

1. Close P0 items: connectors for the systems in scope, SSO, login throttling, external audit retention, enforced non-demo configuration.
2. Add object storage and a worker queue; run on managed PostgreSQL with PITR; verify restore.
3. Instrument observability and test at expected scale with a soak test.
4. Containerise the sandbox for untrusted code; add approval user-ID binding.
5. Run a penetration test and accessibility audit; complete the restore drill.
6. Pilot with one tenant on non-production data with `assist` mode and a narrow authorized asset list before enabling `enforce` or containment.

## Progress update (2026-12-26)

This update keeps the identity basics and the safety checks. It removes features that were
not verified end to end with real external systems. The table below shows the current state.

### Kept and verified

| Gap | Status |
| --- | --- |
| G-2 SSO/MFA/password reset | OIDC authorization-code flow with PKCE, TOTP MFA setup/verify/disable, password reset request/confirm, change password. SAML is not implemented. Live OIDC was not checked because no credentials were available. |
| G-3 Login rate limiting/lockout | In-memory rate limiter plus per-account failed-login counter and temporary lockout. Login attempts are recorded in `login_attempts`. |
| G-4 Audit externalisation | Append-only file sink and optional webhook sink added to `append_event`. Hash chain unchanged. |
| G-7 Observability | `/metrics` (Prometheus text), `/health/ready`, request counters and durations. |
| G-10 Approval binding | `approvals.requester_id` and `decided_by_id` stored; separation of duties checks user IDs when present. |
| G-13 CSV formula injection | Leading `= + - @` values are quoted in CSV export. |
| G-20 Demo mode | Gated by `COADBEAT_DEMO_MODE`. Production deploys must set it to `false`. |

### Removed or reduced to the verified path

| Gap | Status |
| --- | --- |
| G-1 Live connectors | Only Wazuh is live: read-only alert import from the Wazuh indexer (`WAZUH_INDEXER_*`, bound to one tenant through `WAZUH_TENANT_SLUG`). Other live connector sync and scanner imports are removed. The platform uses seeded and imported data for everything else. |
| G-5 Object storage | Reduced to local storage adapter (`storage.py`). S3 storage code was removed. Report files are saved under the local data directory. |
| G-6 Queue/worker | Removed. `jobs` table and `backend/worker.py` were deleted, and the `worker` service was removed from `docker-compose.yml`. Workflows and reports run synchronously in the API process. |
| G-11 Sandbox | Reduced to process mode. Container sandbox code was removed. Sandbox tests run in a disposable directory with a stripped environment and a timeout. This is not a boundary for hostile code. |
| G-12 RLS | Removed from the migration. Tenant isolation uses application query scoping only. |
| G-14 Retention | Removed with the job queue. No automatic retention job runs now. |
| G-19 Narrative layer | Removed. No LLM or AI phrasing layer is called. Explanations use deterministic template text. |

The config settings for S3 storage (`COADBEAT_STORAGE_BACKEND`, `COADBEAT_S3_*`), container sandbox
(`COADBEAT_SANDBOX_MODE`, `COADBEAT_SANDBOX_DOCKER_IMAGE`, `COADBEAT_SANDBOX_NETWORK`) and AI narrative
(`COADBEAT_NARRATIVE_*`) are kept in `backend/app/config.py` and `.env.example`. No code reads them
at this time, except `storage_backend` and `sandbox_mode` are defaulted to the local/process path.

### Still open

| Gap | Status |
| --- | --- |
| G-8 pgvector/semantic search | Not implemented. |
| G-9 Containment | Still demo-only on non-demo tenants. No live SOAR connector. |
| G-15 Bundle size | Route-level code splitting not applied. Single chunk remains. |
| G-16 Dependency pinning | Requirements still use ranges. Not hash-pinned. |
| G-17 Restore drill | Procedure documented in `scripts/restore_drill.md`. Not yet executed. |
| G-18 Terraform | Reference outline only. Not planned or applied. |

Verified in this update: `pytest` 21 passed; frontend `tsc -b`/Vite build passed; Alembic head applies on
PostgreSQL; `docker compose up -d --build` built both images and started the `db`, `backend` and `frontend`
services in the healthy state. Docker Compose uses `COADBEAT_DEMO_MODE=true` by default for local use.
A public deployment must set `COADBEAT_DEMO_MODE=false` and a strong `COADBEAT_JWT_SECRET`.
