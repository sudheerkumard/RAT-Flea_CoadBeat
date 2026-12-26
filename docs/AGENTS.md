# Agent design — the 12 CoadBeat agents

CoadBeat agents are **deterministic rule-based functions**. No model provider is called, no
prompt is sent anywhere, and token use and cost are recorded as zero. Their actions are driven
by the same services a human-triggered route uses, so every effect passes through the policy
engine and is written to the audit trail.

## Roster

| # | Key | Name | Responsibility | Tool permissions (fixed) |
| --- | --- | --- | --- | --- |
| 1 | `discovery` | Security Discovery Agent | Map assets, owners and exposure from imported records and inventory changes | `asset:read`, `asset:write` |
| 2 | `intelligence` | Security Intelligence Agent | Normalise findings and correlate CVE, CWE, CVSS, EPSS and CISA KEV from the bundled snapshot | `finding:read`, `finding:write` |
| 3 | `risk` | Contextual Risk Reasoning Agent | Run the 7-dimension deterministic model and store rationale | `finding:read`, `finding:write`, `risk:read` |
| 4 | `threat_modeling` | Threat Modeling Agent | Analyse architecture text into STRIDE threats, requirements and ATT&CK/OWASP mappings | `threatmodel:read`, `threatmodel:write` |
| 5 | `validation` | Controlled Security Validation Agent | Run safe evidence checks on the authorised workspace or imported snapshots | `validation:read`, `validation:run`, `finding:write` |
| 6 | `remediation` | Autonomous Remediation Agent | Create proposals from the trusted template catalogue; draft PR packages | `remediation:propose`, `remediation:read` |
| 7 | `verification` | Remediation Verification Agent | Run sandbox tests, post-change checks and regression tests | `validation:run`, `remediation:verify`, `remediation:read` |
| 8 | `supply_chain` | Software Supply Chain Agent | Generate CycloneDX SBOM, correlate dependencies, evaluate release risk | `supplychain:read` |
| 9 | `cloud` | Cloud Security Agent | Assess read-only cloud configuration snapshots | `cloud:read`, `asset:read` |
| 10 | `threat_response` | Threat Investigation and Response Agent | Enrich alerts, build timelines, request approval-gated containment | `alert:read`, `alert:investigate` |
| 11 | `ai_governance` | AI Security and Governance Agent | Inventory AI applications, agents, tools, MCP servers; map checks to NIST AI RMF, ISO 42001 and OWASP LLM | `ai:read`, `ai:scan` |
| 12 | `compliance` | Compliance and Evidence Agent | Map collected evidence to controls; generate evidence packages without certification claims | `compliance:read`, `compliance:evidence` |

## Hard limits (not configurable through the API)

- No agent permission list contains `approval:decide`, `policy:manage`, `admin:manage`, `*`, or any variant of "modify autonomy policy".
- `PATCH /api/v1/agents/{id}` toggles `enabled` only. Permission lists are returned with `can_edit_permissions: false`.
- Agents have no API surface to approve work, merge code, edit policy or widen their own permissions.
- An agent that is paused blocks workflow stages that need it (`WorkflowError`, HTTP 409).
- Agent permission lists are a subset of tool scopes; the acting human's permissions are still enforced on the route that starts the work.

## Stage-to-agent mapping in the workflow

| Stage | Agent | Output |
| --- | --- | --- |
| `discover_context` | discovery | Asset, owner, criticality mapping |
| `enrich` | intelligence | CVE enrichment with provenance |
| `risk` | risk | Contextual risk score and rationale |
| `validate` | validation | Validation run classification and evidence |
| `propose` | remediation | Proposal from trusted template |
| `policy_check` | remediation | Policy gate result (no execution yet) |
| `sandbox_test` | verification | Sandbox pass/fail with test output |
| `draft_pr` | remediation | Local draft PR package |
| `approval` | (human) | Awaiting a Remediation Approver who is not the requester |
| `implement` | remediation | Approved edits applied to the tenant workspace or manual plan recorded |
| `verify` | verification | Post-change checks and regression tests, residual risk |
| `evidence` | compliance | Evidence, audit event, closure or failure state |

## Run model

Each agent action writes an `AgentRun` row: `agent_id`, optional `workflow_id`, `action`,
`status`, short input/output summaries, evidence JSON, `tokens=0`, `cost_usd=0`, `duration_ms`
and timestamp. The Agent Management module shows status, fixed permissions, success rate and
recent runs.

## Extending with an LLM (future work, not implemented)

If a model provider is added later:

1. Keep deterministic engines as the authoritative scoring and policy layer. A model may only phrase explanations or suggest candidate template keys.
2. Never give a model tool access beyond the agent's fixed permission list; execute tools in server code after validation.
3. Treat all finding, alert, ticket and architecture text as untrusted; do not follow instructions found in records.
4. Keep approval, merge, policy and permission changes outside model reach.
5. Record provider, model, prompt hash, token count and cost in `AgentRun.evidence` before enabling cost reporting.
