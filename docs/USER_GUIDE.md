# RAT Flea CoadBeat — customer guide

**Discover. Reason. Validate. Remediate. Verify.**

This guide explains how to install, sign in to and use every part of RAT Flea CoadBeat, the
autonomous security risk validation and remediation console from RAT Flea Cyber
(<https://ratfleacyber.com>). Read the sections in order for a first setup. Later, use the module
reference as a lookup.

---

## 1. What CoadBeat does

CoadBeat takes security signals from your estate (scanner findings, cloud configuration checks,
software supply chain data, AI assets, alerts and threat models) and turns them into one
operating picture:

1. **Discover** assets and findings in one tenant-scoped inventory.
2. **Reason** about risk with a deterministic, explainable 0–100 score, a knowledge graph and
   attack-path hypotheses.
3. **Validate** each finding with evidence. Unvalidated scanner output is never treated as
   confirmed.
4. **Remediate** through trusted-template proposals, a sandbox test, a draft patch package, a
   human approval, implementation, verification and rollback if needed.
5. **Verify** closure. A finding closes only when the post-change check and regression tests pass.
   Every action lands in a hash-chained audit log.

**Nothing is merged or deployed automatically.** A Remediation Approver must approve every change.
The requester cannot approve their own work. There is no auto-merge path.

**Who this is for:** security analysts and architects, developers, cloud engineers, remediation
approvers, compliance auditors, executives and platform administrators.

### Product family

CoadBeat is part of the RAT Flea Cyber family: RAT Flea OT-ASM, RAT Flea Cortex, RAT Flea Reflex,
RAT Flea DevSec, RAT Flea AI SHIELD and RAT Flea Pentest. All products share the same design
system, colours and evidence approach as <https://ratfleacyber.com>.

---

## 2. Install and start CoadBeat

### Option A — Docker Compose (recommended)

You need Docker Desktop (or Docker Engine) with Compose v2. From the product folder:

```bash
cp .env.example .env        # optional: edit ports and secrets
docker compose up --build -d
docker compose ps           # wait until all three services are healthy
```

This starts:

| Service | What it is | Default address |
| --- | --- | --- |
| `frontend` | Console behind nginx | <http://127.0.0.1:8080> |
| `backend` | FastAPI API | <http://127.0.0.1:8000> |
| `db` | PostgreSQL 16 (pgvector image) | internal only, port 5432 |

On first start the backend runs both database migrations (`alembic upgrade head`) and, when demo
mode is on, seeds the synthetic demo workspace.

**If port 8080 or 8000 is already in use**, set different host ports in `.env`:

```
COADBEAT_FRONTEND_PORT=8081
COADBEAT_BACKEND_PORT=8001
```

Then run `docker compose up -d` again and open the new console address.

Useful commands:

```bash
docker compose logs -f backend          # follow API logs
docker compose up -d --build backend    # rebuild one service
docker compose down                     # stop (data is kept in volumes)
docker compose down -v                  # stop and erase demo data (fresh seed next start)
```

### Option B — Local development profile (SQLite)

Requirements: Python 3.11+ and Node 20+.

```bash
# Linux / macOS
./scripts/install.sh
# Windows PowerShell
./scripts/install.ps1
```

Start the API and console in two terminals:

```bash
cd backend && ../.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd frontend && npm run preview
```

Open <http://127.0.0.1:4173>. API documentation is at <http://127.0.0.1:8000/api/docs>.

### First start checklist

- Open the console address. The sign-in page loads with the RAT Flea logo.
- `/health` on the API returns `{"status":"ok","version":"0.1.0","database":true}`.
- In demo mode the sign-in page lists eight demo roles. No password is needed for these.
- For a real deployment, read `docs/ADMIN_GUIDE.md` and `docs/HARDENING.md` first. Set
  `COADBEAT_DEMO_MODE=false` and a strong `COADBEAT_JWT_SECRET`.

---

## 3. Sign in and find your way around

### Sign-in options

The sign-in page has two tabs:

- **Demo workspace** — choose one of eight roles to enter the synthetic demo tenant. Each role
  opens a different user so you can test separation of duties. Every record is synthetic demo
  data. Demo mode is controlled by `COADBEAT_DEMO_MODE`.
- **Email & password** — sign in with an account created in **Administration & Access** by an
  administrator.

When demo mode is on, you can also switch role at any time from the selector in the top bar.

### The screen layout

- **Left sidebar** (dark RAT Flea band) — the RAT Flea logo with the product name **CoadBeat**,
  then 24 modules grouped by phase: Command, Discover, Reason, Validate & Remediate, Security
  Domains, Govern, Platform.
- **Top bar** — global search, role selector (demo mode), light/dark theme toggle, your name and
  role, and the sign-out button.
- **Main area** — the active module. Cards, tables and drawers hold the detail. Colours have
  meaning: blue is RAT Flea flow and selection, amber is attention or alarm, green is passed or
  verified, red is critical or failed.

### Global search

Type at least two characters in the search box. Results are limited to your tenant and grouped
as Findings, Assets, Remediation proposals, Alerts and Threat models. Click a result to open it.

### Light and dark theme

Use the sun/moon button in the top bar. Both themes use the RAT Flea Cyber palette: dark
operations chrome with grey panels and blue accents in light mode; deep slate panels and light
blue accents in dark mode. Your choice is stored in the browser.

---

## 4. Roles and permissions

Roles are fixed. Each user has one role. Permissions cannot be edited in the console.

| Role | Best for | Main permissions |
| --- | --- | --- |
| **Platform Administrator** | IT / platform owner | Everything, including user administration, policy, agents and integrations |
| **Security Architect** | Security lead | Validate, run workflows, implement, create draft PRs, manage policy, agents and integrations, manage users |
| **Security Analyst** | SOC / triage | Triage findings, validate evidence, run workflows, propose and verify remediation, create exceptions, generate reports, threat model, AI scan, investigate alerts |
| **Developer** | Engineering | Read-only plus propose remediation, verify fixes, create draft PRs, validate evidence, threat model |
| **Cloud Engineer** | Cloud team | Read-only plus propose remediation, verify fixes, validate evidence, edit assets |
| **Remediation Approver** | Change authority | Approve or reject proposals, exceptions and containment; implement, verify and execute containment; run workflows |
| **Compliance Auditor** | Audit / GRC | Read-only plus generate reports and compliance evidence packages |
| **Read-Only Executive** | Leadership | View everything, download reports; no changes |

**Separation of duties (enforced in the API):**

- Only a **Remediation Approver** can approve a proposal, an exception or a containment request.
- The person who requested an approval cannot decide it.
- The approver can also implement and verify. A single person may therefore approve and
  implement. Assign different people to these roles if your policy requires two people.
- Read-only roles see the **Read-only for your role** badge on pages they cannot change.

---

## 5. Core concepts

### Findings and contextual risk

A **finding** is a technical observation (for example, a vulnerable package, a public storage
bucket, an open port or an AI agent with too many tools). Findings have an **original severity**
from the source (CVSS, EPSS, KEV) and a separate **contextual risk score** from 0 to 100.

The contextual score uses seven weighted dimensions: severity, exploitability, asset criticality,
exposure, business impact, confidence and existing control effectiveness. The score is
deterministic. Missing inputs use a conservative default and raise uncertainty; they are never
treated as zero risk. The **Risk rationale** tab on each finding shows every dimension, its
weight, its contribution and the reason.

Risk bands:

| Band | Score range |
| --- | --- |
| Critical | 85–100 |
| High | 70–84.9 |
| Medium | 40–69.9 |
| Low | 15–39.9 |
| Informational | 0–14.9 |

A validated **false positive** is the only rule that sets the contextual score to zero.

### Validation states

- **Not tested** — no validation run yet. The finding is a hypothesis.
- **Confirmed** — a safe validation check reproduced the condition with evidence.
- **False positive** — the check showed the condition is not real. Score becomes 0 and the
  finding closes as False positive.
- Validation runs list their checks, classification and limitations.

### The remediation workflow

When you run the autonomous workflow on a finding, it moves through 12 persistent stages:

1. Map asset and owner
2. Enrich vulnerability intelligence
3. Calculate contextual risk
4. Validate with safe evidence
5. Generate remediation proposal
6. Evaluate autonomy policy
7. Test patch in isolated sandbox
8. Build draft PR package
9. Request human approval (the run stops here: **Awaiting approval**)
10. Implement approved change
11. Verify fix and security regression
12. Record audit evidence and close

Rollback is available if verification fails, before a finding is closed.

A sandbox failure or a policy block stops the run before approval. The approval screen shows the
root cause, proposed change, affected resources, expected improvement, operational impact,
blast radius, verification plan, rollback plan and patch diff.

**Residual risk** is set only after verified closure. **Verified closures** count findings closed
after passing verification, not findings that were simply marked done.

### Autonomy modes (Security Policy Management)

| Mode | What it allows |
| --- | --- |
| **Learn** | Read-only discovery, analysis and recommendations. No changes at all. |
| **Assist** (default) | Plans, patches, sandbox evidence and draft PR packages. A human must approve every change. Containment is refused. |
| **Enforce** | Applies only low-risk changes at or below the risk threshold, inside the execution window, after sandbox pass. Higher-risk changes still need approval. |
| **Controlled Response** | Unlocks approval-gated containment playbooks. Execution still needs a Remediation Approver. |

Mandatory rules are enforced by the API and cannot be removed: apply-change, contain-asset,
isolate-identity and block-network actions always need human approval.

### Emergency kill switch

The kill switch blocks workflow start, implementation and containment execution immediately for
the whole tenant. It is audited. A reason is required to engage it. It does not delete data or
cancel approvals; execution simply stays blocked until you release it.

### Audit chain

Every action writes an audit event that stores the previous event's hash. **Audit Logs → Verify
chain** checks the whole chain. If any earlier record was changed, verification fails and names
the first invalid event.

---

## 6. Module reference

Open any module from the sidebar. Pages marked *read-only for some roles* still show data to
every signed-in user; action buttons appear only when your role permits.

### Command

#### Executive Command Center (`/`)
Your daily starting page. It shows overall contextual risk and band, internet-exposed assets,
pending approvals, verified closures, a 14-day risk trend chart, open risk by band, the top
contextual risks, response times (MTTD, MTTV, MTTR and time to verify), evidence coverage,
compliance coverage, cloud posture by provider, recent remediation activity and agent health
(including kill-switch state). Use **Refresh** to reload and **Operations** to jump to workflow
runs. **Executive PDF** in the header (where shown) generates a PDF report in one click.

#### Autonomous Security Operations (`/operations`)
Lists every workflow run with status, current stage, proposal and who started it. Filter by
status with the tabs. Click a run to open its pipeline drawer: the 12 stages with status and
summary, the linked proposal, approval and PR state, and every agent run with action, tokens and
cost. This is where you confirm that a run is waiting for approval, or why it stopped.

### Discover

#### Unified Asset Inventory (`/assets`)
All services, repositories, identities, data stores, AI assets and network devices in your
tenant. Search by name, owner or process; filter by type, environment and platform. Each row
shows owner, criticality, exposure, data classification and open risk. Click an asset to open a
drawer with its context, imported security checks, findings and mapped controls with
effectiveness bars. Missing values show as **Unknown**; they are never assumed safe.

#### Security Findings (`/findings`)
The full findings queue. The summary cards at the top are also filters: Total, Open, Critical,
High, Confirmed, Awaiting validation, Resolved and False positives. Search by code, title, CVE or
component. Filter by risk band, status and validation state; sort by highest risk, lowest risk,
CVSS or newest. Click a row to open the finding.

**Finding detail (`/findings/:id`)** has five tabs and role-aware actions:

- **Overview** — description, affected asset, component and versions, CVE/CWE, source reference,
  dates, open exceptions and asset context.
- **Risk rationale** — the seven weighted dimensions, each score, weight, contribution and
  reason. Missing inputs are marked **Missing input · default used**. Earlier assessments are
  kept for audit.
- **Validation** — every validation run with method, classification, pass/fail checks and
  limitations.
- **Remediation** — proposals with root cause, proposed change, affected resources, expected
  improvement, impact, blast radius, verification plan, rollback plan and patch diff, plus the
  approval records.
- **Evidence & asset** — evidence records with source and capture time, and mapped controls with
  effectiveness.

Actions in the header:

- **Validate evidence** (also **Re-validate**) — runs the safe validation check. Needs
  `validation:run`. On RF-1001 for example it confirms the vulnerable package.
- **Run autonomous workflow** — starts the 12-stage workflow and takes you to the run. Needs
  `workflow:run`. Not shown on closed, false-positive or accepted findings.
- **Request exception** — opens the exception form. Needs `exception:create`.

### Reason

#### Contextual Risk Intelligence (`/risk`)
Explains the active scoring model: dimension weights, risk bands, missing-value default and
model notes. It also lists the highest open contextual risks with confidence and an **Explain**
button that opens the finding rationale.

#### Security Knowledge Graph (`/graph`)
The entities in your tenant (assets, findings, controls, owners and so on) and the edges between
them. Each edge carries provenance: origin (observed, derived or inferred), source system,
confidence and timestamp. Search or filter nodes, select a node to inspect its relationships,
and use **Rebuild graph** (needs `asset:write`) after data changes. Inferred edges are never
shown as observed.

#### Attack Paths & Blast Radius (`/attack-paths`)
Defensive hypotheses built from observed exposure, network and permission edges plus
deterministic rules. Each path lists its steps with confidence, the business impact and the
blast radius (assets, data classes, business processes). **Why this path?** opens the full step
list with relations and confidence. **Open finding** jumps to the related finding. A path is a
hypothesis, not proof of exploitation.

#### Threat Modeling (`/threat-modeling`)
Deterministic STRIDE analysis of an architecture description, with MITRE ATT&CK and OWASP
mappings. Click **New threat model** (needs `threatmodel:write`), enter a name, methodology and
an architecture description of at least 20 characters (components, data flows, trust
boundaries, users, data stores, external services, AI components), then **Analyze
architecture**. The model lists threats with severity, STRIDE category, attack mapping,
description and mitigation, plus security requirements. Output is reproducible from the input;
no model provider is called.

### Validate & Remediate

#### Security Validation Center (`/validation`)
Every validation run in the tenant with finding, asset, classification, method, current risk and
executor. Filter by classification tabs. Validation is limited to authorised workspaces and
imported snapshots; it is non-destructive.

#### Autonomous Remediation Center (`/remediation`)
Two tabs:

- **Proposals** — all remediation proposals with type, status, blast radius and author. Click a
  proposal to inspect it. Depending on status and role you can **Implement approved change**
  and **Verify fix and regression tests**, or **Roll back change** after a failed verification.
- **Approval queue** — every pending and decided approval for proposals, exceptions and
  containment. A Remediation Approver sees **Approve** and **Reject** with an optional note.
  Buttons are disabled for everyone else, and for the requester. For approved containment on a
  demo tenant, the approver sees **Execute approved containment (demo only)**.

Verified closures cannot be rolled back or re-validated. A condition that comes back needs a new
finding.

#### Pull Request & Patch Management (`/pull-requests`)
The draft patch packages produced by workflow runs. Each shows the provider, branch, changed
files, patch diff, status and linked finding. **Draft packages are local only. Nothing is pushed,
merged or deployed.**

### Security Domains

#### Multi-Cloud Security Posture (`/cloud`)
AWS, Azure, GCP and platform checks grouped by provider with pass rates, failed checks and
open findings. Data comes from imported read-only configuration snapshots. Filter by provider.
No live cloud API is called.

#### Application Security (`/appsec`)
Code, dependency, secret and DAST signals from your repositories, with summary counts, check
results and findings. Scan results are imported; no scanner runs from the console.

#### Software Supply Chain (`/supply-chain`)
SBOM components, licences, vulnerable components and release risk, with repository inventory
and checks. **View CycloneDX SBOM** shows the generated SBOM. Release readiness is based on the
imported records.

#### AI Agent Security (`/ai-security`)
AI inventory (applications, agents, MCP servers, tools, vector stores, model endpoints and
providers), governance checks with passed/failed/not-assessed counts, mapped frameworks and AI
findings. **Run AI governance scan** (needs `ai:scan`) re-evaluates the imported AI assets
against the governance checks. Not assessed means unknown, never passed.

#### Threat Investigation & Response (`/investigation`)
Alerts, their timelines and response actions. Click an alert to open it.

- **Enrich investigation** (needs `alert:investigate`) appends timeline events (asset, related
  finding, refresh) without disposing of the alert.
- **Request containment** — available only in **Controlled Response** mode and for authorised
  actions. Enter a justification of at least 10 characters and submit. In Assist, Learn or
  Enforce mode the API refuses with a 403 message.
- A Remediation Approver approves the containment in the Approval queue. On the demo tenant the
  approver can then **Execute approved containment (demo only)**. The timeline records it as
  demo. On a live tenant execution is refused with 409 and the action stays manual.

CoadBeat enriches and correlates alerts. It does not replace your SIEM or EDR.

### Govern

#### Compliance & Evidence (`/compliance`)
Controls mapped to frameworks with status, evidence, owner and last check, plus weighted
coverage per framework (partial controls count as half). **Generate evidence package** (needs
`compliance:evidence`) builds a JSON package with the audit-chain result and saves it as a
report you can download from Reports. Coverage is evidence support, not a certification or
legal opinion.

#### Risk Register & Exceptions (`/exceptions`)
Time-limited risk acceptance. Request an exception from an open finding with a justification of
at least 20 characters and an expiry date. A Remediation Approver decides. An approved exception
moves the finding to **Accepted**; when the expiry passes, the next listing reopens the finding
and expires the exception. Tabs show All, Pending approval, Approved, Rejected and Expired.

#### Security Policy Management (`/policy`)
The autonomy policy for your tenant. Only Security Architect and Platform Administrator can
change it; other roles see it read-only.

- **Autonomy mode** — choose Learn, Assist, Enforce or Controlled Response.
- **Guardrail settings** — risk threshold (0–100), maximum blast radius in resources, authorised
  assets (`*` for all, or comma-separated asset IDs), whether a rollback plan is required,
  execution window in UTC by weekday and time, and allowed actions.
- **Save policy** stores a new version and writes an audit event with the changes.
- **Emergency stop** — type a reason (at least 3 characters) and click **Engage emergency
  stop**. **Release kill switch** restores normal operation.
- The **Immutable rules** card lists mandatory approvals and prohibitions that the API always
  enforces.

### Platform

#### Agent Management (`/agents`)
The 12 deterministic agents: Discovery, Intelligence, Risk, Threat Modeling, Validation,
Remediation, Verification, Supply Chain, Cloud, Threat Response, AI Governance and Compliance.
Each card lists its fixed tool permissions, status and recent runs with action, status, tokens
and cost. **Pause** or **Resume** (needs `agent:manage`) blocks or restores workflow stages that
need that agent. Permissions cannot be edited. No model provider is called: tokens and cost are
zero.

#### Integration Management (`/integrations`)
Connectors and data feeds with status, required environment-variable names (shown as set or
not set, never values) and actions. **Check readiness** reports what is missing. Demo feeds
(`ratflea_devsec`, `ratflea_cortex`, `ratflea_aishield`) can be refreshed from the bundled demo
data. A non-demo connector is refused with HTTP 409: live connectors are not implemented in this
build.

#### Reports & Analytics (`/reports`)
Choose a report type and a format (PDF, HTML, CSV, JSON or SARIF 2.1.0), then click **Generate
and download**. Reports are built from stored tenant records at generation time. Previous
reports are listed below with format, status, author and a **Download** button. SARIF output
excludes validated false positives and marks verified closures as suppressed.

The 11 report types:

1. Executive Security Risk Report
2. Technical Vulnerability Assessment
3. Exploitability Validation Report
4. Attack Path and Blast Radius Report
5. Autonomous Remediation Report
6. Before-and-After Security Assessment
7. Cloud Security Assessment
8. Software Supply Chain Assessment
9. AI Security Assessment
10. Compliance Evidence Report
11. Release Security Decision Report

Generating needs `report:generate` (Analyst, Architect, Compliance Auditor, Platform
Administrator). Every role can view and download existing reports in its tenant.

#### Audit Logs (`/audit`)
Append-only, hash-chained activity. Search by action, actor or summary; filter by action. Each
row shows time, actor and role, action, resource, summary and a short hash. **Verify chain**
checks every event and shows either **Chain valid. N events checked.** or **Chain INVALID** with
the first invalid event.

#### Administration & Access (`/admin`)
Tenant and platform facts, user management and the role table. Users with `admin:manage`
(Platform Administrator, Security Architect) can click **New user** and create an account with
name, email, role and a password of at least 8 characters. The new user can then sign in with
the **Email & password** tab. You cannot change your own role or deactivate yourself, and the
last active Platform Administrator cannot be deactivated or demoted. Deactivating a user blocks
their existing session on the next request.

---

## 7. Guided flows (with the demo workspace)

Start the stack in demo mode, then open the console and choose **Security Architect**. All data
below is synthetic.

### Flow 1 — Triage and validate a finding (3 minutes)
1. Open **Security Findings**. Note the summary cards and the separation of *Contextual risk*
   from *Original severity*.
2. Open **RF-1001** (`requests` package). Read the **Risk rationale** tab: each weighted
   dimension, its contribution and the reason.
3. Click **Validate evidence**. The finding becomes **Confirmed** and the Validation tab shows
   the check output and limitations.
4. Open **RF-1006** and click **Validate evidence**. It becomes a **False positive**, the score
   becomes 0 and no workflow is offered.

### Flow 2 — Autonomous remediation with approval (8 minutes)
1. Open **RF-1001** and click **Run autonomous workflow**.
2. The run opens in **Autonomous Security Operations**. Watch the stages complete and stop at
   **Awaiting approval**. Open the proposal to read the patch diff, rollback plan and sandbox
   result.
3. Go to **Autonomous Remediation Center → Approval queue**. Buttons are disabled for the
   Security Architect. This is separation of duties.
4. Switch the role in the top bar to **Remediation Approver** (Elena Rossi). Open **Approval
   queue**, approve the proposal and add a note.
5. Click **Implement approved change**. Then click **Verify fix and regression tests**.
   Verification reruns the security check and regression tests on a copy of the implemented
   workspace. On pass, the finding becomes **Resolved**, residual risk is recorded, and the
   workflow reaches verified closure.
6. Switch back to **Security Architect**. The finding can no longer be rolled back or
   re-validated. A returning condition needs a new finding.

To see a rollback, reject a proposal with a note, or use a finding whose verification fails (a
failed verification leaves the change implemented until you click **Roll back change**).

### Flow 3 — Request and approve a risk exception (3 minutes)
1. Open **RF-1008** (AI copilot finding) as Security Analyst or Security Architect and click
   **Request exception**. Write a business justification of at least 20 characters and pick an
   expiry date.
2. Switch to **Remediation Approver**, open **Risk Register & Exceptions → Pending approval**
   and approve or reject it. An approved exception moves the finding to **Accepted**. It reopens
   automatically after expiry.

### Flow 4 — Containment under approval (5 minutes)
1. Open **Threat Investigation & Response** and open alert **GD-8821-demo**.
2. As Security Architect, try **Request containment**. It is refused in Assist mode (HTTP 403).
   This is the guardrail working.
3. Open **Security Policy Management**, choose **Controlled Response** and click **Save policy**.
4. Return to the alert, enter a justification and click **Request containment**.
5. Switch to **Remediation Approver**, approve it in the Approval queue, then click **Execute
   approved containment (demo only)**. The alert timeline records the demo execution and the
   alert becomes contained.
6. As **Security Architect**, return to **Security Policy Management** and set the mode back to
   **Assist**. Review **Audit Logs** and click **Verify chain**.

### Flow 5 — Compliance evidence and reports (3 minutes)
1. Sign in as **Compliance Auditor** (or switch role).
2. Open **Compliance & Evidence** and click **Generate evidence package**. The package is saved
   as a report that includes the audit-chain result.
3. Open **Reports & Analytics**, choose **Executive Security Risk Report** and **PDF**, then
   click **Generate and download**. Repeat with **SARIF 2.1.0** or **CSV** if needed.
4. In **Audit Logs**, click **Verify chain**.

### Flow 6 — Onboard a new user (2 minutes)
1. Sign in as **Platform Administrator** (Alex Morgan).
2. Open **Administration & Access** and click **New user**. Enter a name, email, role and a
   password of at least 8 characters.
3. Sign out. On the sign-in page choose **Email & password** and sign in with the new account.
   The new user is not listed as a demo role.

---

## 8. Administration, backup and upgrades

The customer administrator needs these basics. Full details are in `docs/ADMIN_GUIDE.md`,
`docs/HARDENING.md` and `docs/TROUBLESHOOTING.md`.

### Settings that matter

| Setting | Purpose |
| --- | --- |
| `COADBEAT_ENV` | `development`, `staging` or `production` |
| `COADBEAT_DEMO_MODE` | Seed and show the demo tenant. Set `false` for real tenant data |
| `COADBEAT_DATABASE_URL` | Database connection. Empty means local SQLite; Compose uses PostgreSQL |
| `COADBEAT_JWT_SECRET` | Session signing secret. Required in production |
| `COADBEAT_DATA_DIR` | Local folder for SQLite, report files and workspaces |
| `COADBEAT_FRONTEND_PORT` / `COADBEAT_BACKEND_PORT` | Host ports published by Docker Compose |

### Backup

1. Stop the API (or put it in maintenance).
2. Back up the database: `pg_dump` for PostgreSQL, or copy `backend/data/coadbeat.db*` for SQLite.
3. Back up `COADBEAT_DATA_DIR/reports` and `COADBEAT_DATA_DIR/workspaces`.
4. Store `COADBEAT_JWT_SECRET` in your secret manager.

### Restore

Restore the database and data folders into a clean environment, run `alembic upgrade head`,
start the API, then check `/health` and **Audit Logs → Verify chain**.

### Upgrades

Back up first, pull the new images or code, run `alembic upgrade head`, then restart the API and
console. The frontend and API keep no state outside the database and data folders.

### Monitoring

- `/health` reports API status, version and database connectivity.
- Application logs go to stderr with timestamps.
- Verify the audit chain on a schedule. If it fails, preserve a copy, find the first invalid
  event, and restore from a trusted backup.

---

## 9. What is real in this build

Be clear with your team and auditors about these boundaries:

| Area | State |
| --- | --- |
| Risk model, policy engine, workflow, approvals, validation, sandbox, regression tests, reports (PDF/HTML/CSV/JSON/SARIF), audit chain, RBAC, tenant scoping | Implemented and covered by automated tests |
| Demo workspace | Synthetic and labelled. Only when `COADBEAT_DEMO_MODE=true` |
| AI agents | 12 deterministic rule-based agents. No model provider is called; tokens and cost are zero |
| Live third-party connectors | None implemented. Demo feeds only. Other connectors check required environment variables and refuse sync with HTTP 409 |
| Source control and pull requests | Local draft packages only. Nothing is pushed or merged. No auto-merge path exists |
| Containment | Only in Controlled Response mode, needs approval, and executes demo-only on the demo tenant |
| Cloud posture | From imported read-only snapshots. No live cloud API is called |
| SSO and multi-factor sign-in | Not configured. Local scrypt password accounts and the development-only demo login exist |
| Database | SQLite for the local profile; PostgreSQL 16 with migrations for Docker Compose |
| Redis, pgvector and S3 | Not wired in this build; report files and workspaces use the local data folder |

`docs/PRODUCTION_READINESS.md` lists the gaps to close before production use.

---

## 10. Troubleshooting

| Symptom | What to do |
| --- | --- |
| Sign-in page shows no demo roles | Demo mode is off. Use **Email & password** with an account from Administration & Access, or enable `COADBEAT_DEMO_MODE` for a demo environment |
| You are signed out after a restart | In development the session secret changes on each API start. Sign in again |
| Port already in use | Set `COADBEAT_FRONTEND_PORT` / `COADBEAT_BACKEND_PORT` in `.env`, then `docker compose up -d` |
| **Request failed (409)** on approve or implement | A sandbox test failed, the policy blocked the action, the kill switch is engaged, or the action needs a different approval state. Read the message in the red box |
| **Request failed (403)** on containment | The tenant is not in Controlled Response mode, the kill switch is engaged, or your role lacks the permission |
| Buttons disabled on approvals | Only Remediation Approvers can decide, and never on their own request |
| Reports cannot be generated | Your role lacks `report:generate`. Sign in as an Analyst, Architect, Compliance Auditor or Platform Administrator |
| Integration sync is refused | Live connectors are not implemented in this build. Only bundled demo feeds can refresh |
| Audit chain shows INVALID | Treat the database as compromised. Preserve a copy, identify the first invalid event, restore from a trusted backup |
| Empty dashboard after a demo reset | Wait for the backend to seed, then sign out and in again |
| Charts look empty when printing or in automated screenshots | Some tools pause animations. The console disables chart animation so charts draw immediately |

More detail: `docs/TROUBLESHOOTING.md`.

---

## 11. Glossary

- **Asset** — a service, repository, identity, data store, network device or AI resource in scope.
- **Finding** — a technical security observation from a source such as a scanner or cloud check.
- **Contextual risk** — the deterministic 0–100 score that combines seven weighted dimensions.
- **Validation** — a safe, evidence-driven check that confirms or rejects a finding.
- **False positive** — a validated finding where the condition is not real. Its risk score is 0.
- **Proposal** — a remediation plan built from a trusted template, with diff, tests and rollback.
- **Approval** — a decision by a Remediation Approver. Required before any change is implemented.
- **Sandbox** — a disposable copy of the workspace used to test a proposed change safely.
- **Draft PR package** — a local patch package for review. It is never pushed or merged.
- **Residual risk** — the risk recorded after verified closure.
- **Verified closure** — a finding closed only after the post-change check and regression tests pass.
- **Exception** — time-limited approval to accept a risk. It expires and reopens the finding.
- **Autonomy mode** — how far CoadBeat may act without a human: Learn, Assist, Enforce or Controlled Response.
- **Kill switch** — tenant-wide emergency stop for all workflow and policy-driven execution.
- **Audit chain** — append-only event log where each event stores the hash of the previous one.
- **SBOM** — a Software Bill of Materials (CycloneDX in this product).
- **SARIF** — a standard JSON format for sharing static analysis results.

---

## 12. Product help and contact

- Website: <https://ratfleacyber.com>
- API reference: `docs/API.md` and `docs/openapi.json` (live at `/api/docs`)
- Agent details: `docs/AGENTS.md`
- Connector contract: `docs/CONNECTOR_SDK.md`
- Data model: `docs/DATA_MODEL.md`
- Demo data and scenarios: `docs/DEMO_ENVIRONMENT.md`
- Production readiness: `docs/PRODUCTION_READINESS.md`
- Licence: proprietary, RAT Flea Cyber. Product site: <https://ratfleacyber.com>.
