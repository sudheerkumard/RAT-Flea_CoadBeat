# Product Requirements Document — RAT Flea CoadBeat

## 1. Product summary

RAT Flea CoadBeat is an enterprise autonomous security engineering platform. It discovers and
correlates security signals, reasons about contextual risk, validates exploitability safely,
proposes and (with human approval) implements remediation, and verifies closure with evidence.

Tagline: **Discover. Reason. Validate. Remediate. Verify.**
Product family: RAT Flea Cyber — <https://ratfleacyber.com>.

## 2. Problem statement

Security teams receive more scanner output than they can triage. Severity scores ignore asset
context, scanner claims are not validated, fixes bypass review, and closure is asserted without
evidence. Auditors cannot reconstruct who approved what, why, and on which evidence.

CoadBeat addresses four gaps:

1. **Prioritisation** — contextual risk that combines technical severity, exploit likelihood, exposure, asset criticality, business impact, validation evidence and control weakness.
2. **Proof** — deterministic validation that confirms, mitigates or rejects a finding, and records limitations.
3. **Safe autonomy** — a policy engine with four autonomy modes, mandatory prohibitions and approval gates. Agents cannot approve their own work, widen permissions or bypass policy.
4. **Closure evidence** — post-change verification, rollback, residual risk, hash-chained audit trail and exportable reports.

## 3. Personas and primary jobs

| Persona | Role key | Primary jobs |
| --- | --- | --- |
| Platform Administrator | `platform_admin` | Create users, review system profile, manage policy and agents |
| Security Architect | `security_architect` | Tune autonomy policy, run workflows, implement changes, manage agents and integrations |
| Security Analyst | `security_analyst` | Triage findings, validate, run workflows, investigate alerts, request exceptions |
| Developer | `developer` | View findings, validate, propose fixes, create draft PR packages |
| Cloud Engineer | `cloud_engineer` | Review cloud posture, maintain asset context, propose and verify cloud fixes |
| Remediation Approver | `remediation_approver` | Independently approve or reject proposals, exceptions and containment; implement and execute |
| Compliance Auditor | `compliance_auditor` | Review control mapping, generate evidence packages and reports |
| Read-Only Executive | `executive_readonly` | View dashboards and reports without write access |

## 4. Scope — 24 console modules

1. Executive Command Center — posture metrics, risk trend, top risks, cloud posture, workflow feed, agent health.
2. Autonomous Security Operations — 12-stage persistent workflow runs and stage detail.
3. Unified Asset Inventory — assets, owners, exposure, criticality, checks, controls, linked findings.
4. Security Findings — filters, summaries, finding detail with rationale, validation, remediation, evidence.
5. Contextual Risk Intelligence — weighted model, bands, versioned policy, top risks.
6. Security Knowledge Graph — entities and provenance-tagged edges with origin, source system, confidence and time.
7. Attack Path & Blast Radius — defensive path hypotheses, hop count, blast radius, business impact.
8. Security Validation Center — validation runs, classification, checks and limitations.
9. Autonomous Remediation Center — proposals, sandbox evidence, approvals, implement, verify, rollback.
10. Pull Request & Patch Management — local draft PR packages and patch diffs.
11. Multi-Cloud Security Posture — AWS, Azure, GCP and platform checks from imported snapshots.
12. Application Security — SAST/SCA/secret/DAST findings, repositories, branch controls.
13. Software Supply Chain Security — CycloneDX SBOM, components, licences, provenance, release gate.
14. Threat Modeling — deterministic STRIDE analysis with ATT&CK/OWASP mappings and requirements.
15. AI Agent Security — AI inventory, tools, MCP servers, vector stores, governance checks mapped to NIST AI RMF, ISO 42001 and OWASP LLM.
16. Threat Investigation & Response — alerts, timeline enrichment, playbook actions, approval-gated containment.
17. Compliance & Evidence — framework coverage, control evidence, evidence package export.
18. Risk Register & Exceptions — time-limited risk acceptance with independent approval and expiry.
19. Security Policy Management — autonomy mode, scope, allowed actions, threshold, window, blast radius, kill switch.
20. Agent Management — agent status, fixed tool permissions, run history, pause/resume.
21. Integration Management — connector catalogue, readiness checks, demo feeds, honest state.
22. Reports & Analytics — 11 report types in PDF, HTML, CSV, JSON and SARIF 2.1.0.
23. Audit Logs — searchable hash-chained events with chain verification.
24. Administration & Access Management — tenant, users, roles, system profile.

Cross-cutting: finding detail route, global search, dark and light themes, product-family link.

## 5. Functional requirements (key)

- **FR-1 Tenancy**: every tenant-owned row carries `tenant_id`; all reads and writes filter by the authenticated tenant; cross-tenant IDs return 404.
- **FR-2 Auth**: local email/password accounts with scrypt hashing and JWT sessions. Demo login is available only when demo mode is on; demo accounts have unusable random passwords.
- **FR-3 RBAC**: eight fixed roles. Permissions are checked server-side on every route. Role definitions cannot be edited through the API.
- **FR-4 Risk**: deterministic seven-dimension model. Missing inputs use the conservative default (50) and raise uncertainty. Only a validated false positive sets the score to zero.
- **FR-5 Policy modes**: learn (read/analyse only), assist (propose; human approval before implementation), enforce (pre-approved low-risk changes inside a time window after sandbox pass), controlled_response (approval-gated containment under playbooks).
- **FR-6 Mandatory guardrails**: `merge_without_approval`, `disable_audit_logging`, `delete_evidence`, `expand_own_permissions`, `bypass_approval`, `modify_autonomy_policy` are always prohibited. `apply_change`, `contain_asset`, `isolate_identity`, `block_network` always require approval. Policy updates re-add these.
- **FR-7 Workflow**: 12 persistent stages; idempotent start via `Idempotency-Key`; sandbox failure blocks approval; rejection is terminal for that run; verified closure requires passing post-change checks and regression tests.
- **FR-8 Separation of duties**: requester cannot approve a proposal or exception; approval decisions require the `remediation_approver` role; exceptions require it even for administrators.
- **FR-9 Kill switch**: blocks workflow start, implementation and containment execution; release is audited.
- **FR-10 Reports**: generated from stored records only; SARIF excludes false positives and suppresses verified closures; compliance reports state they are not a certification.
- **FR-11 Audit**: append-only, SHA-256 hash chain per tenant, verification endpoint, no API to edit or delete events.
- **FR-12 Integrations**: credentials from server environment only; never returned by the API. The lightweight profile ships demo feeds only.

## 6. Non-functional requirements

- Multi-tenant isolation, least privilege, secure defaults, no silent failures.
- No hardcoded credentials; production refuses to start without `COADBEAT_JWT_SECRET`.
- Request bodies capped (2 MB) with security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).
- Deterministic outputs for identical inputs (risk, threat models, validation).
- Report generation and workflow execution are synchronous in the lightweight profile. Long-running or queued execution requires a worker adapter that calls the same service functions.
- Frontend: React 18, TypeScript strict, Vite 6, Tailwind; dark/light themes; responsive down to phone width.

## 7. Acceptance criteria

| # | Criterion | Verified by |
| --- | --- | --- |
| AC-1 | Unauthenticated requests to protected endpoints return 401 | `test_health_and_auth_required` |
| AC-2 | Read-only roles cannot validate, run workflows, generate reports, edit policy or manage users | `test_rbac_denies_write_for_read_only_roles` |
| AC-3 | A second tenant cannot read or act on demo-tenant records | `test_tenant_isolation` |
| AC-4 | Risk scores are bounded, explainable and never treat missing data as zero | `test_risk_model_*` |
| AC-5 | Policy gates enforce mode, scope, prohibition, blast radius, approval and kill switch | `test_policy_gates`, `test_kill_switch_blocks_workflow_start` |
| AC-6 | The full workflow closes a finding only after approval, implementation and passing verification; rollback/re-validation are refused after closure | `test_full_remediation_workflow_and_separation_of_duties` |
| AC-7 | Rejected approvals block implementation | `test_rejected_approval_blocks_implementation` |
| AC-8 | An unused vulnerable dependency is validated as a false positive with score 0 | `test_validation_turns_unused_dependency_into_false_positive` |
| AC-9 | Mandatory prohibitions and approvals survive policy edits | `test_policy_update_preserves_mandatory_rules_and_validates_input` |
| AC-10 | Exceptions need an independent Remediation Approver and move the finding to Accepted | `test_exception_requires_independent_approver` |
| AC-11 | Containment is refused in assist mode, refused for non-playbook actions, needs approval, and executes only as demo | `test_containment_is_gated_by_mode_approval_and_demo_tenant` |
| AC-12 | All 11 report types generate; PDF/HTML/CSV/JSON/SARIF download correctly | `test_reports_all_types_and_formats` |
| AC-13 | Audit chain validates and detects tampering | `test_audit_chain_is_valid_and_tamper_evident` |
| AC-14 | Agents have no approval/policy/wildcard permission and cannot edit permissions | `test_agents_cannot_widen_permissions_and_can_be_paused` |
| AC-15 | Non-demo connectors refuse sync and report unverified state honestly | `test_integrations_report_state_honestly` |
| AC-16 | Threat models and AI scans are deterministic; unknown controls are `not_assessed` | `test_threat_model_and_ai_scan_are_deterministic_and_safe` |

## 8. Out of scope for this build

Live third-party connectors (source control, cloud, SIEM, ticketing, chat), LLM provider calls,
SSO federation, Redis/Celery workers, object storage integration, browser automation
scanners, and automated code merge. See `PRODUCTION_READINESS.md` for the path to add them.
