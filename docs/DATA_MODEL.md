# Data model, graph schema and audit chain

Schema source of truth: `backend/app/models.py`. Initial migration:
`backend/alembic/versions/b31c76915903_initial_schema.py` (generated from the metadata and
applied to a clean SQLite database).

## Conventions

- Every tenant-owned table has `tenant_id` with an index; queries always filter by the authenticated tenant first.
- Timestamps are naive UTC datetimes (`utcnow()`); the API serialises them with a `Z` suffix.
- Flexible attributes are JSON columns (`details`, `evidence`, `metadata`, `stages`, `context`, ...).
- Secrets and password hashes are never serialised (`user_out` excludes `password_hash`).

## Relational tables

| Table | Purpose | Key columns |
| --- | --- | --- |
| `tenants` | Tenant record | `name`, `slug` (unique), `plan`, `is_demo` |
| `users` | Local accounts | `tenant_id`, `email` (unique), `name`, `role`, `password_hash`, `is_active` |
| `assets` | Unified inventory | `name`, `asset_type`, `environment`, `cloud_provider`, `region`, `owner`, `criticality` (1–5), `internet_exposed`, `data_classification`, `business_process`, `regulatory_scope`, `metadata` (reachability, security_checks, tools, ...), `source`, `confidence` |
| `controls` | Compensating/detective controls | `asset_id` (nullable = tenant-wide), `name`, `control_type`, `effectiveness` (0–100), `status` |
| `risk_policies` | Versioned risk model | `version`, `weights`, `category_bands`, `missing_default`, `active` |
| `findings` | Security findings | `code` (unique per tenant), `title`, `category`, `source`, `asset_id`, `cve`, `cwe`, `cvss`, `epss`, `kev`, `component`, `installed_version`, `fixed_version`, `original_severity`, `status`, `validation_status`, `risk_score`, `risk_category`, `risk_confidence`, `risk_uncertainty`, `details`, `evidence`, `owner`, `remediation_sla_days`, `residual_risk`, timing fields |
| `risk_assessments` | Immutable scoring history | `finding_id`, `policy_version`, `score`, `category`, `confidence`, `uncertainty`, `dimensions`, `rationale` |
| `validation_runs` | Validation evidence | `finding_id`, `workflow_id`, `mode`, `status`, `classification`, `checks`, `evidence`, `limitations`, `sandbox`, `executed_by` |
| `remediation_proposals` | Proposed changes and containment | `finding_id` (nullable for containment), `remediation_key`, `title`, `proposal_type`, `status`, `root_cause`, `proposed_change`, `affected_resources`, `expected_improvement`, `operational_impact`, `blast_radius`, `required_approvals`, `verification_plan`, `rollback_plan`, `edits`, `patch_diff`, `sandbox_test`, `created_by`, timing fields |
| `approvals` | Human approval records | `proposal_id`, `requested_by`, `approver_role`, `status`, `decided_by`, `decision_note`, `decided_at` |
| `pull_requests` | Local draft patch packages | `proposal_id`, `provider` (`local`), `number`, `title`, `branch`, `status`, `url` (null), `diff_stat` |
| `workflow_runs` | Persistent workflow state | `finding_id`, `proposal_id`, `workflow_type`, `status`, `current_stage`, `stages` (JSON list), `context`, `idempotency_key`, `initiated_by`, `error`, timing fields |
| `agents` | Agent registry | `key` (unique per tenant), `ordinal`, `name`, `description`, `permissions`, `status`, `enabled`, `last_run_at` |
| `agent_runs` | Agent activity | `agent_id`, `workflow_id`, `action`, `status`, `input_summary`, `output_summary`, `evidence`, `tokens`, `cost_usd`, `duration_ms` |
| `graph_edges` | Knowledge graph | `source_key/type/label`, `target_key/type/label`, `relation`, `origin`, `source`, `confidence`, `created_at` |
| `threat_models` | Architecture analyses | `name`, `methodology`, `input_text`, `threats`, `requirements`, `status`, `created_by` |
| `alerts` | Investigation queue | `source`, `external_id`, `title`, `severity`, `status`, `asset_id`, `description`, `details`, `timeline`, `recommended_actions` |
| `compliance_controls` | Framework mapping | `framework`, `control_id`, `title`, `status`, `evidence`, `owner`, `last_checked_at`; unique (`tenant_id`, `framework`, `control_id`) |
| `exceptions` | Risk acceptance | `finding_id`, `reason`, `status`, `requested_by`, `approved_by`, `expires_at`, `decided_at` |
| `integrations` | Connector catalogue | `key` (unique per tenant), `name`, `category`, `status`, `description`, `config`, `health`, `last_checked_at`, `last_sync_at` |
| `reports` | Generated reports | `report_type`, `title`, `format`, `status`, `content` (inline formats), `file_path` (PDF), `generated_by` |
| `risk_snapshots` | Daily posture trend | `snapshot_date`, `overall_score`, `critical`, `high`, `medium`, `low` |
| `autonomy_policies` | Autonomy guardrails | `mode`, `authorized_assets`, `allowed_actions`, `prohibited_actions`, `risk_threshold`, `approval_required`, `execution_window`, `max_blast_radius`, `rollback_required`, `agent_permissions`, `kill_switch`, `version`, `updated_by` |
| `audit_events` | Hash-chained activity | `actor_id`, `actor_name`, `actor_role`, `action`, `resource_type`, `resource_id`, `summary`, `metadata`, `prev_hash`, `hash` (unique), `created_at` |

### Relationship summary

```
tenant 1─* user, asset, finding, control, policy, agent, integration, report, audit_event
asset 1─* finding, control (control.asset_id nullable)
finding 1─* risk_assessment, validation_run, remediation_proposal, exception
remediation_proposal 1─* approval, pull_request
finding 1─* workflow_run; proposal 1─* workflow_run (proposal_id)
agent 1─* agent_run
```

## Enumerations used by the engines

- Finding `status`: `open`, `in_progress`, `resolved`, `false_positive`, `accepted`.
- `validation_status`: `not_tested`, `confirmed`, `likely_exploitable`, `potentially_exploitable`, `mitigated`, `false_positive`, `inconclusive`.
- Proposal `status`: `proposed`, `pending_approval`, `approved`, `rejected`, `implemented`, `verified`, `verification_failed`, `rolled_back`, `failed`.
- Workflow `status`: `running`, `awaiting_approval`, `awaiting_implementation`, `awaiting_verification`, `completed`, `rejected`, `blocked`, `failed`.
- Approval `status`: `pending`, `approved`, `rejected`.
- Autonomy `mode`: `learn`, `assist`, `enforce`, `controlled_response`.

## Graph schema

Nodes are keyed `<type>:<id>`, e.g. `asset:3`, `finding:7`, `internet:edge-gateway`, `data:customer profiles`. Node types observed in the demo graph include `asset`, `finding`, `internet`, `data`, `identity`, `control` and `policy`.

Edge types (`relation`):

| Relation | Meaning | Typical origin |
| --- | --- | --- |
| `has_finding` | Asset has a finding | observed |
| `exposes` | Internet entry exposes an asset | observed / derived |
| `routes_to` | Network path from one asset to another | observed |
| `can_access` | Identity can access an asset | observed |
| `stores_data` | Asset stores a data class | derived |
| `protected_by` | Control reduces weakness on an asset | observed |
| `owns` | Owner/team relationship | derived |

Provenance columns: `origin` (`observed` = recorded directly from a record; `derived` = documented
deterministic mapping; `inferred` = suggested relationship needing confirmation), `source` system,
`confidence` 0–1, `created_at`. Inferred edges are visually distinct in the console and are never
described as observed.

## Audit chain

`prev_hash` = previous event hash for the tenant, or `GENESIS`. Hash input is the pipe-joined
string `prev_hash | tenant_id | actor_name | actor_role | action | resource_type | resource_id |
summary | canonical_json(metadata) | created_at.isoformat()`. Canonical JSON uses sorted keys and
compact separators. `GET /api/v1/audit/verify` recomputes the chain; the first mismatch returns
`valid: false` with `first_invalid_id` and `index`.

## Migration and backup notes

- Generate/apply: `cd backend && alembic upgrade head` (uses `COADBEAT_DATABASE_URL` or the local SQLite file).
- `init_db()` still calls `create_all` for development convenience. For an existing database created by `create_all`, stamp the baseline with `alembic stamp head` instead of upgrading.
- Backup: stop writes, copy the SQLite file (or `pg_dump` for PostgreSQL) plus `COADBEAT_DATA_DIR/reports` and `COADBEAT_DATA_DIR/workspaces`. Restore by placing the files back and running `alembic upgrade head`. A restore drill was not executed in this build.
