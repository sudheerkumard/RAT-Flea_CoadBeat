# Threat Model — RAT Flea CoadBeat platform

Scope: the CoadBeat backend, console, demo workspace and deployment files. This is a design
threat model for the platform its defender operates, not a customer threat model.

## Assets

1. Tenant records (assets, findings, proposals, approvals, audit events, reports).
2. Policy configuration and the integrity of approval decisions.
3. Credentials: JWT signing secret and connector environment variables.
4. The authorised workspace and its sandbox copies.
5. Report artifacts (PDF, HTML, CSV, JSON, SARIF).
6. The audit chain.

## Trust boundaries and actors

- Anonymous internet client, authenticated user of tenant A, authenticated user of tenant B.
- Read-only roles, write roles, approval role, administrator.
- Agent code executing inside the API process.
- External systems (scanners, clouds, source control) that are not connected in this build.

## Threats and controls

| ID | Threat | Impact | Controls in this build | Residual risk / gap |
| --- | --- | --- | --- | --- |
| T-01 | Cross-tenant data access via object IDs | Data disclosure or change | Every query filters by `tenant_id`; `owned_or_404` returns 404 for foreign IDs; tokens bind `tid`; tested | Add row-level security in PostgreSQL for defence in depth |
| T-02 | Privilege escalation by editing roles | Unauthorised approval or policy change | Roles and permissions are code constants; no role/permission API; `user.role` changes require admin and cannot change own role or last admin | SSO group mapping not implemented |
| T-03 | Requester approves their own change or exception | Loss of independent review | Approval decision checks `approver_role == remediation_approver` and compares requester name; exceptions enforce the same; tested | Names are not unique identifiers; use user IDs for requester binding in production |
| T-04 | Agent bypasses policy or self-approves | Unapproved production change | Agents are plain functions with no credential; `AGENT_TOOL_PERMISSIONS` never includes approval, policy or wildcard; agent permissions cannot be edited through the API; policy engine gates every execution path; tested | Future LLM tool-calling must run behind the same permission checks |
| T-05 | Malicious or accidental auto-merge | Unreviewed code release | No source-control connector, no push, no merge route; PR records are local drafts with `provider=local` | When adding a connector, keep merge out of scope or require a second approval outside CoadBeat |
| T-06 | Prompt injection through finding, alert or architecture text | Instructed agent performs harmful action | No LLM is called. Threat-model input is parsed by deterministic rules and stored as plain text. Report renderers HTML-escape all record text | Before any LLM integration, treat all record text as untrusted and use allow-listed tools |
| T-07 | Arbitrary file write or path traversal through report download or workspace | Read/write outside data dir | PDF download path must exist and resolve inside `report_root`; workspace copies live under `data_dir`/temp and are deleted; template edits apply only to known files | Add object storage with server-side keys before multi-node deployment |
| T-08 | Command injection in sandbox tests | Execute attacker commands on host | Templates are fixed find/replace pairs; test command is a fixed argv list (`python -I test_app.py <scope>`); no shell=True; minimal environment, no proxy variables; hard timeout | Process isolation is not a container. Run untrusted code only in containers or VMs with no credentials |
| T-09 | Audit log tampering or deletion | Loss of non-repudiation | Append-only API, SHA-256 hash chain with `prev_hash`, verification endpoint; no update/delete route | An operator with database access can rewrite the whole chain; ship events to WORM storage or an external SIEM |
| T-10 | Token theft or replay | Session hijack | HS256 JWT with expiry (default 480 min); HTTPS required at the proxy; secret from env, random per boot in dev and mandatory in production | Add short-lived access tokens, refresh rotation, and cookie flags if switching to cookies |
| T-11 | Brute force on password login | Account takeover | scrypt password hashing; demo accounts have unusable random passwords; generic 401 message | No rate limiting or lockout in the app; add at proxy and account level |
| T-12 | Credential leakage through integration API | Secret disclosure | API returns only variable names and set/unset state; never values | Connector code, once added, must keep secrets server-side and redact logs |
| T-13 | Unauthorised containment | Business disruption | Containment only in `controlled_response`, playbook actions only, approval required, blast-radius limit, kill switch; execution refused (409) for live tenants | Real containment needs a dedicated write-scoped connector with its own confirmation |
| T-14 | False closure of a finding | Risk remains while reported closed | Closure requires approved implementation then verification with passing checks and regression tests; verified closures cannot be rolled back or re-validated; tested | Manual-plan findings rely on operator-entered evidence; mark those clearly and require attestation |
| T-15 | Denial of service via large payloads or long reports | Availability | 2 MB request body cap; report generation synchronous; pagination on list routes | Queues and worker limits are needed for production volume |
| T-16 | Supply-chain compromise of dependencies | Platform compromise | Dependencies pinned in `package-lock.json`; SBOM generated (`docs/sbom`); no post-install scripts added | Pin Python lockfile with hashes, add image signing and provenance attestation |
| T-17 | Error leakage | Reconnaissance | Generic 500 message; logs hold details; validation errors are field-level | Review logs for sensitive values before shipping to an external SIEM |
| T-18 | Misconfigured demo in production | Synthetic data mistaken for real security state | Demo seed only when `COADBEAT_DEMO_MODE` is true and defaults to true only for `COADBEAT_ENV=development`; demo rows carry `is_demo` tenant and UI banner | Enforce `COADBEAT_DEMO_MODE=false` in production deploy templates (Helm default is false) |

## Data-flow notes

- Finding ingestion accepts `details` JSON and stores it; report HTML escapes all values. CSV cells
  are written by the `csv` module (quoted). Spreadsheet formula injection (leading `=`, `+`, `-`, `@`)
  is not neutralised in CSV export — treat exported CSV as untrusted when opening in spreadsheets.
- Threat-model input is bounded to 20,000 characters and processed in memory.
- Alerts are enriched by appending timeline events; the timeline is never truncated by the API.

## Security testing performed

Automated tests in `backend/tests/test_coadbeat.py` cover authentication, RBAC, tenant isolation,
policy gates, separation of duties, approval bypass attempts, containment gating, audit tamper
detection, false-positive handling and honest integration reporting. No penetration test, fuzzing
or dependency CVE scan was performed as part of this build.
