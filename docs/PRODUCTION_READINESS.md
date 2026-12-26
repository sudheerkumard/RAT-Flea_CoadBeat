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
| Compose / Helm / Terraform | Files provided. **Docker images were not built and Compose was not run in this session.** Terraform is a reference outline and was not planned or applied. |
| SBOM | `docs/sbom/coadbeat-sbom.json` generated from installed Python and locked npm direct dependencies (27 components) |

## Not verified

- Docker Compose startup end-to-end (postgres service, nginx proxy, healthchecks).
- Helm template rendering or installation (`helm lint`/`helm template` not run).
- PostgreSQL runtime behaviour (tests ran on SQLite; migrations were not run on PostgreSQL).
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

The following gaps were addressed in code. Items that need external systems or
credentials remain documented as partial.

| Gap | Status |
| --- | --- |
| G-2 SSO/MFA/password reset | OIDC authorization-code flow with PKCE, TOTP MFA setup/verify/disable, password reset request/confirm, change password. SAML still not implemented. |
| G-3 Login rate limiting/lockout | In-memory rate limiter plus per-account failed-login counter and temporary lockout. Login attempts are recorded in `login_attempts`. |
| G-4 Audit externalisation | Append-only file sink and optional webhook sink added to `append_event`. Hash chain unchanged. |
| G-5 Object storage | S3-compatible adapter (`storage_backend=s3`) with local fallback. Report PDFs use it. |
| G-6 Queue/worker | Database-backed `jobs` table plus worker process (`backend/worker.py`) calling the same service functions. |
| G-7 Observability | `/metrics` (Prometheus text), `/health/ready`, request counters and durations. |
| G-10 Approval binding | `approvals.requester_id` and `decided_by_id` stored; separation of duties checks user IDs when present. |
| G-11 Sandbox | Optional container mode (`COADBEAT_SANDBOX_MODE=docker`) with no network, read-only root and memory limit. |
| G-12 RLS | PostgreSQL RLS policies added in migration, keyed by `app.tenant_id` session variable. |
| G-13 CSV formula injection | Leading `= + - @` values are quoted in CSV export. |
| G-14 Retention | `retention_cleanup` job handler deletes reports older than the configured age. |
| G-15 Bundle size | Route-level code splitting not yet applied; single chunk remains. |
| G-19 Narrative layer | Optional OpenAI-compatible phrasing layer added, off by default; deterministic core unchanged. |
| G-1 Live connectors | Connectivity verification and sync for 20 connectors; Semgrep and Trivy report import implemented. Other connectors verify credentials only. |
| G-8 pgvector/semantic search | Not implemented; profile claim remains open. |
| G-9 Containment | Still demo-only on non-demo tenants; live SOAR connector not implemented. |
| G-16 Dependency pinning | Requirements still use ranges; not hash-pinned. |
| G-17 Restore drill | Procedure documented in `scripts/restore_drill.md`; not yet executed. |
| G-18 Terraform | Still a reference outline; not applied. |
| G-20 Demo mode | Already gated; enforce `COADBEAT_DEMO_MODE=false` in production. |

Verified in this update: `pytest` 21 passed; frontend `tsc -b`/Vite build passed; Alembic autogenerate applied; metrics endpoint added.
