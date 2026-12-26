# RAT Flea CoadBeat

**Discover. Reason. Validate. Remediate. Verify.**

RAT Flea CoadBeat is a multi-tenant security risk validation and remediation platform from
[RAT Flea Cyber](https://ratfleacyber.com). It turns scanner findings, cloud configuration checks,
alerts, threat models and software supply-chain data into:

1. **Explainable contextual risk** — a deterministic 0–100 score with seven weighted dimensions and a stored rationale.
2. **Safe validation** — evidence-driven checks against an authorised synthetic workspace or imported snapshots.
3. **Approval-gated remediation** — trusted-template proposals, an isolated sandbox, reviewable patch diffs, a local draft PR package, human approval, implementation, verification and rollback.
4. **Verified closure** — a finding is closed only when post-change checks and regression tests pass. Forensic evidence and a hash-chained audit trail are kept.

The console has 24 modules plus finding detail, and the API exposes 62 documented paths. The
console uses the RAT Flea Cyber brand: the RAT Flea logo and favicon from ratfleacyber.com, and
the same palette, fonts and dark operations chrome as the other RAT Flea products.

## Quick start (lightweight local profile)

Requirements: Python 3.11+ and Node 20+.

```bash
# Linux / macOS
./scripts/install.sh

# Windows PowerShell
./scripts/install.ps1
```

Run the API and the console in two terminals:

```bash
cd backend && ../.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd frontend && npm run preview
```

Open <http://127.0.0.1:4173>. In development the API seeds a synthetic demo tenant (`rat-flea-demo`) and
the login page lets you enter the workspace as any of eight roles to test separation of duties.
API docs: <http://127.0.0.1:8000/api/docs> (OpenAPI JSON at `/api/openapi.json`, static copy in `docs/openapi.json`).

For the **frontend dev server** (`npm run dev`), Vite needs `--configLoader runner` on Windows hosts
that have an empty `tsconfig.json` or `package.json` in a parent directory. `npm run preview` serves the
built console and proxies `/api` to the API on port 8000. Both scripts already include the flag.

### Docker Compose

```bash
docker compose up --build
```

This starts PostgreSQL 16 (pgvector image), the API and the console behind nginx on
<http://127.0.0.1:8080>. The backend runs `alembic upgrade head` before the API starts and seeds the
synthetic demo workspace when `COADBEAT_DEMO_MODE=true`. Host ports are loopback-only and can be
changed with `COADBEAT_FRONTEND_PORT` and `COADBEAT_BACKEND_PORT` (in the shell or a local `.env`);
this repository's local `.env` uses 8081 because 8080 was already in use on the test machine. Set
`COADBEAT_JWT_SECRET` (required in production) and strong database passwords before any non-local
use. Set `COADBEAT_DEMO_MODE=false` for real tenants.

Screenshots of the running stack are in `docs/screenshots/` (`brand-*.png` show the current RAT Flea
branding; the earlier `0*.png` files show the console before the rebrand).

### Free public hosting

`render.yaml` and `backend/Dockerfile` deploy the API on Render free. The console builds
for Cloudflare Pages, with `VITE_API_BASE_URL` set to the API origin. The database uses
Neon free PostgreSQL. See [docs/DEPLOY_FREE.md](docs/DEPLOY_FREE.md) for the steps and
limits. The Blueprint sets `COADBEAT_ENV=production`, `COADBEAT_DEMO_MODE=false` and a
generated `COADBEAT_JWT_SECRET`. Set `COADBEAT_BOOTSTRAP_ADMIN_EMAIL` and
`COADBEAT_BOOTSTRAP_ADMIN_PASSWORD` to create the first administrator.

### Kubernetes / Helm

```bash
helm upgrade --install coadbeat ./deploy/helm/coadbeat \
  --set jwtSecret="$(openssl rand -hex 32)" \
  --set databaseUrl="postgresql+psycopg://coadbeat:CHANGE_ME@db:5432/coadbeat"
```

See `deploy/helm/coadbeat/values.yaml` for ingress, persistence, network policy and resources.
`deploy/terraform` is a reference outline only and has not been applied.

## What is real and what is not

Be clear about the boundaries of this build:

| Area | State |
| --- | --- |
| Risk model, policy engine, workflow, approvals, validation, sandbox, regression tests, reports (PDF/HTML/CSV/JSON/SARIF), audit chain, RBAC, tenant scoping | Implemented and covered by `backend/tests` (21 tests) |
| Demo workspace | Synthetic and labelled. Seeded only when `COADBEAT_DEMO_MODE` is true (default only in development) |
| AI agents | 12 deterministic rule-based agents. **No model provider is called.** Tokens and cost are zero |
| Live third-party connectors | **Wazuh only, read-only.** Alerts are imported from the Wazuh indexer (see `docs/CONNECTOR_SDK.md`). Demo feeds are bundled; all other connectors check environment-variable readiness only and refuse sync with HTTP 409 |
| Source control / PRs | Local draft packages only. Nothing is pushed or merged. No auto-merge path exists |
| Containment | Allowed only in `controlled_response` mode, requires approval, and executes **demo-only** on the demo tenant |
| Cloud posture | From imported read-only snapshots. No live cloud API is called |
| PostgreSQL / pgvector / Redis / S3 | PostgreSQL is supported through `COADBEAT_DATABASE_URL` (migration in `backend/alembic`). Redis and S3 are target-profile services **not wired** in this build; report files and workspaces are stored on the local filesystem |
| SSO (OIDC/SAML) | Not configured. Local scrypt password accounts and the development-only demo login exist |
| Terraform | Reference outline only, never applied |

See `docs/PRODUCTION_READINESS.md` for the full assessment and the list of gaps to close before production.

## Repository layout

```
backend/
  app/                 FastAPI application (models, engines, services, routes)
  alembic/             Alembic environment and initial schema migration
  fixtures/workspace/  Synthetic payments service used for validation and patching
  tests/               pytest suite
frontend/
  src/                 React + TypeScript + Tailwind console (24 modules)
deploy/
  helm/coadbeat/       Helm chart
  terraform/           AWS reference outline (not applied)
docs/                  PRD, architecture, threat model, agent design, data model, guides, SBOM, OpenAPI
scripts/               Installers and SBOM generator
```

## Documentation

- [docs/PRD.md](docs/PRD.md) — product requirements, personas, scope, acceptance criteria
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — high-level and low-level architecture, security boundaries
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — threats and controls for the platform itself
- [docs/AGENTS.md](docs/AGENTS.md) — the 12 agents, permissions, limits
- [docs/DATA_MODEL.md](docs/DATA_MODEL.md) — relational schema, graph schema, audit chain
- [docs/API.md](docs/API.md) — API overview and conventions
- [docs/CONNECTOR_SDK.md](docs/CONNECTOR_SDK.md) — connector contract and readiness rules
- [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — complete customer guide: install, sign-in, roles, concepts, all 24 modules, guided flows, troubleshooting and glossary
- [docs/ADMIN_GUIDE.md](docs/ADMIN_GUIDE.md) — tenants, users, roles, policy, operations
- [docs/HARDENING.md](docs/HARDENING.md) — production security checklist
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — common failures and fixes
- [docs/DEMO_ENVIRONMENT.md](docs/DEMO_ENVIRONMENT.md) — demo data and scenarios
- [docs/DEPLOY_FREE.md](docs/DEPLOY_FREE.md) — free public hosting on Render, Neon and Cloudflare Pages
- [docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md) — readiness assessment
- [docs/sbom/coadbeat-sbom.json](docs/sbom/coadbeat-sbom.json) — CycloneDX 1.5 SBOM

## Tests

```bash
cd backend && ../.venv/Scripts/python.exe -m pytest -q
```

The suite covers authentication, RBAC, tenant isolation, the risk model, policy gates, the full
validate → propose → approve → implement → verify → close workflow, rejection, false-positive
disposition, kill switch, policy immutability of mandatory rules, exceptions, containment gating,
all report types and formats, the tamper-evident audit chain and honest integration reporting.

## Licence and contact

Proprietary — RAT Flea Cyber. Product site: <https://ratfleacyber.com>.
