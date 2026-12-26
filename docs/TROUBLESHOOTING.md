# Troubleshooting

## API does not start

| Symptom | Cause | Fix |
| --- | --- | --- |
| `COADBEAT_JWT_SECRET must be set in production` | `COADBEAT_ENV=production` without a secret | Set `COADBEAT_JWT_SECRET` to a long random value, or use `COADBEAT_ENV=development` locally |
| `ModuleNotFoundError: app` | Running uvicorn from the repository root | `cd backend` first, or set `PYTHONPATH=backend` |
| `sqlite3.OperationalError: unable to open database file` | `COADBEAT_DATA_DIR` does not exist and SQLite cannot create the file | Create the directory first |
| `psycopg` connection error | PostgreSQL not reachable or wrong `COADBEAT_DATABASE_URL` | Check host/port/credentials in the URL; confirm the database is healthy |
| Demo tenant missing | `COADBEAT_DEMO_MODE=false` or environment is not development | Set `COADBEAT_DEMO_MODE=true` for development only, restart, or create a real tenant |

## Console does not load

| Symptom | Cause | Fix |
| --- | --- | --- |
| `npm run dev` fails with `Unexpected end of file in JSON` for `../../../../../tsconfig.json` or `package.json` | An empty `tsconfig.json` or `package.json` exists in a parent directory above the project | The npm scripts use `--configLoader runner` to avoid esbuild reading parent files. Rebuild with `npm run build` and serve with `npm run preview` |
| Blank page after login | API not running or proxy target wrong | Confirm `curl http://127.0.0.1:8000/health` works. The Vite proxy forwards `/api` to `127.0.0.1:8000` |
| `401` and redirect to login | Token expired or secret changed (restart in development generates a new secret) | Sign in again |
| `The API is not reachable` banner | Backend down or wrong port | Start uvicorn on port 8000 or update the proxy target |

## Login

- Demo buttons missing: demo mode is off. Use email and password.
- Demo accounts cannot sign in with a password by design; use the Demo workspace tab.
- "Account is inactive or no longer valid for this tenant": user deactivated or JWT secret rotated. Sign in again or reactivate the user.
- After restarting the API in development, old sessions become invalid (new random JWT secret). This is expected.

## Workflows and approvals

| Symptom | Meaning | Action |
| --- | --- | --- |
| Workflow status `blocked` at `sandbox_test` | Sandbox verification failed | Open the run, read the test output in the proposal's sandbox evidence, fix the template/workspace, run again |
| `409` "A human approval from a Remediation Approver is required" | Implementation attempted before approval | Approve first in the Approval queue as Remediation Approver |
| Approve/Reject buttons disabled | You are not the Remediation Approver, or you are the requester | Switch role (demo) or ask the approver. Separation of duties is enforced server-side |
| `409` "Only an implemented change can be verified" | Verify attempted before implementation | Implement the approved proposal first |
| `409` "Proposal ... is 'verified' and cannot be rolled back here" | Closure is final | Create a new finding if the condition returns |
| `423` kill switch active | Emergency stop is engaged | Release it in Security Policy Management (needs a reason) |
| Workflow start `409` because an agent is paused | A required agent is disabled | Resume it in Agent Management |

## Validation and findings

- "The finding has an accepted risk exception": validate is blocked while the finding is Accepted. Exceptions expire automatically; until then the status stays Accepted.
- Finding already resolved: create a new finding if the condition returns.
- A dependency finding validated as false positive: the workspace does not use that component in the code path; the score is 0 by design.

## Reports

- PDF download 404 "report artifact is missing": the PDF file was removed from the data dir. Regenerate the report.
- Large PDFs take a few seconds: generation is synchronous.
- SARIF excludes false positives and suppresses resolved findings by design.
- Report generation forbidden (403): your role lacks `report:generate` (read-only executive cannot generate).

## Integrations

- "No live connector is implemented ... Nothing was imported" (409): expected. Only demo feeds can sync in this build.
- Environment variables show "not set": set them in the server environment and restart the API; values are never shown in the UI by design.

## Containment

- 403 "Containment requires Controlled Response mode": set the autonomy mode to `controlled_response` first.
- 409 "No write-capable containment connector is configured for this live tenant": expected for non-demo tenants. Execute the approved playbook in your own tooling and record evidence.

## Docker and Kubernetes

- `docker compose` backend unhealthy: check `docker compose logs backend`; usually the database password or `COADBEAT_JWT_SECRET` in production.
- Frontend container returns 502 on `/api`: backend not ready yet; wait for its healthcheck.
- Helm install fails with `jwtSecret is required`: pass `--set jwtSecret=...` or `--set existingSecret=...`.

## Tests and migrations

- Pytest collects `fixtures/workspace/test_app.py`: run pytest from `backend/` where `pytest.ini` limits `testpaths = tests`.
- Alembic "table already exists" on a database created by `create_all`: run `alembic stamp head` once instead of `upgrade head`.
- To reset local demo data: stop the API, delete the data directory created for development (`backend/data` by default), and start again.
