# Security hardening guide

Checklist for running CoadBeat beyond a local development machine.

## 1. Secrets and configuration

- [ ] Set `COADBEAT_ENV=production` and `COADBEAT_DEMO_MODE=false`. Startup now requires `COADBEAT_JWT_SECRET`.
- [ ] Generate the JWT secret with at least 32 bytes of entropy (`python -c "import secrets; print(secrets.token_urlsafe(48))"`) and store it in a secret manager, not in git or an image.
- [ ] Rotate the JWT secret periodically. Rotation invalidates all sessions; users sign in again.
- [ ] Provide database credentials only through `COADBEAT_DATABASE_URL` (or the Helm secret). Never bake them into images or compose files.
- [ ] Leave connector variables unset until a connector is implemented and authorised.
- [ ] Do not commit `.env` files. `.gitignore` excludes `.env` and `.env.*` except `.env.example`.

## 2. Network and transport

- [ ] Terminate TLS at a trusted reverse proxy or ingress. The app itself serves HTTP.
- [ ] Restrict API and console ports to trusted networks. The Compose file binds to `127.0.0.1` by default.
- [ ] Set CORS origins with `COADBEAT_CORS_ORIGINS` (comma-separated console URLs) or keep same-origin through the proxy (default).
- [ ] Add rate limiting for `/api/v1/auth/login` and `/api/v1/auth/demo` at the proxy as an extra layer. The app has an in-memory login rate limiter and per-account lockout.
- [ ] Keep `COADBEAT_DEMO_MODE=false` so the demo login endpoint returns 403.
- [ ] Apply the nginx security headers (provided in `frontend/nginx.conf`: CSP, nosniff, DENY, no-referrer).

## 3. Identity and access

- [ ] Create named accounts for each person; do not share accounts. Demo accounts are not for production.
- [ ] Give `platform_admin` to the smallest possible group. Use `security_architect`, `security_analyst`, `remediation_approver` and read-only roles for day-to-day work.
- [ ] Keep the approval role separate from the people who raise proposals and exceptions.
- [ ] Deactivate leavers immediately; existing tokens fail on the next request.
- [ ] SSO (OIDC/SAML) is not implemented. If required, add it in front of the app and document the mapping to local roles.

## 4. Policy and autonomy

- [ ] Start in `assist` or `learn`. Only move to `enforce` after reviewing the threshold and execution window.
- [ ] Use `authorized_assets` to scope execution to named assets rather than `*` where practical.
- [ ] Keep `rollback_required=true`.
- [ ] Use `controlled_response` only when an approval process for containment is in place.
- [ ] Test the kill switch in a non-peak window and confirm who can engage it.
- [ ] Remember the mandatory prohibitions and approvals always remain, even if a PATCH tries to remove them.

## 5. Data and storage

- [ ] In PostgreSQL, enable encryption at rest, automated backups and point-in-time recovery; enable row-level security if you need defence in depth beyond application scoping.
- [ ] Protect the data directory: report PDFs and workspaces contain tenant security data.
- [ ] Set a retention policy for `reports`, `workspaces`, `audit_events` and `agent_runs`. The app does not delete them automatically.
- [ ] Ship audit events to an external append-only store (WORM/SIEM) to protect against a database administrator rewriting the chain.
- [ ] Treat CSV exports as untrusted in spreadsheets; formula injection is not neutralised.

## 6. Runtime and sandbox

- [ ] Run the backend container as non-root (provided Dockerfile and Helm security context do this).
- [ ] Keep no network credentials in the API environment beyond what connectors need.
- [ ] Sandbox isolation is process-level for trusted synthetic tests. Do not run untrusted workspaces or templates on a shared host; use a disposable container or VM.
- [ ] Report generation is CPU-bound and synchronous. Limit concurrent report requests at the proxy.
- [ ] Run behind a worker/queue before high-volume use (not included).

## 7. Supply chain

- [ ] Build images from pinned tags/digests; scan images and dependencies in CI.
- [ ] Regenerate the SBOM after dependency changes: `python scripts/generate_sbom.py`.
- [ ] Add image signing and provenance attestation (for example cosign) in your registry.
- [ ] Review GitHub Actions permissions; the supplied CI workflow uses `contents: read`.

## 8. Monitoring and incident response

- [ ] Alert on `/health` failures and on 5xx rates.
- [ ] Alert on `audit.chain_invalid` events and periodic `GET /api/v1/audit/verify` failures.
- [ ] Alert on `policy.kill_switch` engaged, `approval.rejected` spikes, `integration.*` failures and repeated 401/403 responses.
- [ ] Keep the incident runbook: preserve DB copy, preserve logs, verify chain, identify affected tenant, rotate JWT secret and connector credentials, restore from backup if data integrity is in doubt.

## 9. Known gaps to close before production

See `docs/PRODUCTION_READINESS.md` for the full list: live connectors, SSO, rate limiting/lockout,
external audit retention, object storage, queue/worker, observability instrumentation, PostgreSQL
RLS, containerised sandbox for untrusted code, restore drill.
