# Administrator guide

## Configuration (environment variables)

| Variable | Purpose | Notes |
| --- | --- | --- |
| `COADBEAT_ENV` | `development`, `staging`, `production` | Demo mode defaults to true only for `development` |
| `COADBEAT_DATA_DIR` | Local directory for SQLite, report PDFs and workspaces | Default `backend/data` |
| `COADBEAT_DATABASE_URL` | SQLAlchemy URL, e.g. `postgresql+psycopg://user:pass@host:5432/coadbeat` | Empty = local SQLite file in the data dir |
| `COADBEAT_DEMO_MODE` | Seed and expose the synthetic demo tenant | Set `false` for real tenant data |
| `COADBEAT_JWT_SECRET` | HS256 signing secret | **Required** when `COADBEAT_ENV=production`; startup fails without it. Dev generates a random per-boot secret |
| Connector variables | See `.env.example` and `docs/CONNECTOR_SDK.md` | Names only are returned by the API |

JWT lifetime is 480 minutes (`Settings.jwt_ttl_minutes`; change in `backend/app/config.py`).

## Starting the platform

```bash
# Local development (demo workspace seeded)
cd backend && ../.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd frontend && npm run preview     # after npm run build; http://127.0.0.1:4173

# Docker Compose
docker compose up --build          # console on http://127.0.0.1:8080, API on 127.0.0.1:8000
```

In containers the backend entrypoint runs `alembic upgrade head` before uvicorn starts.

## Tenants and demo data

- The demo tenant has slug `rat-flea-demo` and `is_demo=true`. It is created idempotently when demo mode is on at startup.
- Creating additional tenants and switching tenants is not exposed through the console. Tenants and their first administrator are created in the database (see `backend/tests/test_coadbeat.py::test_tenant_isolation` for the pattern).
- Never enable the demo seed in production. `COADBEAT_DEMO_MODE=false` is the default in the Helm values.

## Users and roles

- Only `platform_admin` and `security_architect` have `admin:manage` in the built-in role table. Use `platform_admin` for account administration.
- Create users in **Administration & Access** with a strong initial password (8+ characters, stored as scrypt). Share the password out of band and ask the user to change it by recreating the account if compromised.
- Roles are fixed code definitions (see `backend/app/permissions.py` and the Roles card in the console). They cannot be changed through the API.
- Protections: you cannot change your own role or deactivate yourself; the last active Platform Administrator cannot be deactivated or demoted; duplicate emails are rejected; deactivating a user invalidates their existing tokens on the next request.

## Autonomy policy operations

- Review the policy after any role change. Recommended starting mode for real tenants is `assist`.
- `enforce` auto-applies only when: action is `apply_change`/`execute_remediation`, action is allowed, sandbox passed, risk score ≤ threshold, and current UTC time is inside the execution window. Keep the threshold low and the window narrow.
- `controlled_response` only unlocks approval-gated containment playbooks. Execution still needs a Remediation Approver and only runs automatically on demo tenants.
- Engage the emergency kill switch (with a reason) if agent or policy-driven execution must stop immediately. It is audited in the hash chain.
- Policy changes increment `version` and write an audit event with before/after values.

## Agents

- 12 agents are registered per tenant. Pause an agent to block workflow stages that require it.
- Permissions shown are fixed tool scopes. There is no route to edit them.
- Deterministic mode: no model provider, zero tokens, zero cost. If you later add an LLM, read `docs/AGENTS.md` first.

## Audit and evidence

- Verify the audit chain from **Audit Logs → Verify chain** or `GET /api/v1/audit/verify`.
- If verification fails, treat the database as compromised: preserve a copy, identify the first invalid event, and restore from a trusted backup.
- Compliance evidence packages are stored in `reports` as JSON reports and can be downloaded from Reports.
- Ship audit events to an append-only external store for stronger non-repudiation (not implemented in this build).

## Backup and restore

1. Stop the API (or put it in read-only maintenance).
2. Back up the database: copy `backend/data/coadbeat.db*` for SQLite, or `pg_dump` for PostgreSQL.
3. Back up `COADBEAT_DATA_DIR/reports` and `COADBEAT_DATA_DIR/workspaces`.
4. Back up `COADBEAT_JWT_SECRET` in your secret manager.
5. Restore into a clean data directory, run `alembic upgrade head`, start the API, and check `/health` and `/api/v1/audit/verify`.

## Upgrades

1. Back up as above.
2. Pull the new code/images.
3. Run `alembic upgrade head`.
4. Restart the API and console. The console and API are stateless apart from data files.

## Monitoring

- `/health` returns `{"status": "ok", "database": true, "version": "..."}`.
- Application logs go to stderr with timestamps. Unhandled errors return a generic 500 and are logged with stack traces.
- OpenTelemetry, Prometheus metrics and Grafana dashboards are target-profile items and are not instrumented in this build.
