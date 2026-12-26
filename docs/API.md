# API reference

Base URL: `http://127.0.0.1:8000`. All routes are under `/api/v1` except `/health`.
Interactive docs: `/api/docs` (Swagger UI), `/api/redoc`, schema `/api/openapi.json`.
Static schema copy: [`docs/openapi.json`](openapi.json) (62 paths).

## Conventions

- **Auth**: `Authorization: Bearer <JWT>` from `POST /api/v1/auth/login` or `POST /api/v1/auth/demo` (demo mode only).
- **Errors**: `{"detail": "..."}` with 4xx/5xx. Foreign-tenant IDs return 404. Validation errors return 422. Unhandled errors return a generic 500 message.
- **Pagination**: list routes accept `page` and `page_size` and return `pagination: {page, pages, total, page_size}`.
- **Tenant scoping**: implicit from the token; there is no tenant parameter.
- **Idempotency**: `POST /api/v1/workflows` accepts `Idempotency-Key` header or `idempotency_key` body field and returns the original run for a repeated key.

## Endpoint groups

### System
| Method | Path | Notes |
| --- | --- | --- |
| GET | `/health` | status, version, database reachable |
| GET | `/api/v1/meta` | app name, tagline, version, module list |

### Auth
| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/auth/config` | public; app metadata, demo users when demo mode is on |
| POST | `/api/v1/auth/login` | email + password |
| GET | `/api/v1/auth/demo-users` | public in demo mode |
| POST | `/api/v1/auth/demo` | demo mode only; `{role}` |
| GET | `/api/v1/auth/me` | authenticated |
| GET | `/api/v1/dashboard` | authenticated; posture metrics from stored records |

### Inventory and risk
| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/assets` | authenticated; filters `q`, `asset_type`, `environment`, `cloud_provider`, `criticality`, `exposed` |
| POST | `/api/v1/assets` | `asset:write` |
| GET, PATCH | `/api/v1/assets/{id}` | read / `asset:write` (PATCH rescores open findings) |
| GET | `/api/v1/findings` | authenticated; filters `q`, `status`, `validation_status`, `risk_category`, `category`, `source`, `asset_id`, `cloud`, `severity`, `min_score`, `max_score`, `sort` |
| POST | `/api/v1/findings` | `finding:write` |
| GET, PATCH | `/api/v1/findings/{id}` | read / `finding:write` (owner, SLA) |
| POST | `/api/v1/findings/{id}/validate` | `validation:run` |
| GET | `/api/v1/risk/policy` | authenticated |
| GET | `/api/v1/validations` | authenticated |

### Workflows, remediation, approvals, policy
| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/workflows`, `/workflows/{id}` | authenticated |
| POST | `/api/v1/workflows` | `workflow:run` |
| GET | `/api/v1/proposals`, `/proposals/{id}` | authenticated |
| POST | `/api/v1/proposals/{id}/implement` | `remediation:implement`; requires approved proposal |
| POST | `/api/v1/proposals/{id}/verify` | `remediation:verify`; requires implemented proposal |
| POST | `/api/v1/proposals/{id}/rollback` | `remediation:implement`; implemented or failed verification only |
| GET | `/api/v1/approvals` | authenticated; includes `can_decide` |
| POST | `/api/v1/approvals/{id}/decision` | `approval:decide`; approver role, not requester |
| GET | `/api/v1/pull-requests` | authenticated; local packages only |
| GET, PATCH | `/api/v1/policy` | read / `policy:manage` |
| POST | `/api/v1/policy/kill-switch` | `policy:manage` |

### Intelligence
| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/graph`, `/attack-paths`, `/cloud`, `/appsec`, `/supply-chain`, `/sbom` | authenticated |
| POST | `/api/v1/graph/rebuild` | `asset:write` |
| GET, POST | `/api/v1/threat-models` | read / `threatmodel:write` |
| GET | `/api/v1/threat-models/{id}` | authenticated |
| GET, POST | `/api/v1/ai-security`, `/ai-security/scan` | read / `ai:scan` |

### Governance and response
| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/alerts`, `/alerts/{id}` | authenticated |
| POST | `/api/v1/alerts/{id}/investigate` | `alert:investigate` |
| POST | `/api/v1/alerts/{id}/containment` | `alert:investigate`; controlled_response mode, playbook action only |
| POST | `/api/v1/containment/{proposal_id}/execute` | `remediation:contain`; approved containment, demo tenant only |
| GET | `/api/v1/compliance` | authenticated |
| POST | `/api/v1/compliance/evidence` | `compliance:evidence` |
| GET, POST | `/api/v1/exceptions` | read / `exception:create` |
| POST | `/api/v1/exceptions/{id}/decision` | `approval:decide`; remediation_approver role, not requester |

### Platform
| Method | Path | Permission |
| --- | --- | --- |
| GET | `/api/v1/agents` | authenticated |
| PATCH | `/api/v1/agents/{id}` | `agent:manage`; toggles `enabled` only |
| GET | `/api/v1/agent-runs` | authenticated |
| GET | `/api/v1/integrations` | authenticated |
| POST | `/api/v1/integrations/{id}/check` | `integration:manage` |
| POST | `/api/v1/integrations/{id}/sync` | `integration:manage`; 409 for non-demo connectors |
| GET, POST | `/api/v1/reports` | read / `report:generate` |
| GET | `/api/v1/reports/{id}` | authenticated |
| GET | `/api/v1/reports/{id}/download` | authenticated; PDF/HTML/CSV/JSON/SARIF |
| GET | `/api/v1/audit`, `/audit/verify` | authenticated |
| GET | `/api/v1/admin/overview` | authenticated |
| POST | `/api/v1/admin/users` | `admin:manage` |
| PATCH | `/api/v1/admin/users/{id}` | `admin:manage` |
| GET | `/api/v1/search?q=` | authenticated; tenant-scoped global search |

## Examples

```bash
# Demo session (development only)
TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/demo \
  -H 'Content-Type: application/json' -d '{"role":"security_architect"}' | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

# Validate a finding
curl -s -X POST http://127.0.0.1:8000/api/v1/findings/2/validate -H "Authorization: Bearer $TOKEN"

# Start a workflow (idempotent)
curl -s -X POST http://127.0.0.1:8000/api/v1/workflows \
  -H "Authorization: Bearer $TOKEN" -H 'Idempotency-Key: rf-1001-001' \
  -H 'Content-Type: application/json' -d '{"finding_id":2}'

# Generate and download a report
curl -s -X POST http://127.0.0.1:8000/api/v1/reports -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"report_type":"Executive Security Risk Report","format":"pdf"}'
curl -s -OJ http://127.0.0.1:8000/api/v1/reports/1/download -H "Authorization: Bearer $TOKEN"
```

## Status codes used

`200` OK, `201` created, `401` missing/expired token or inactive user, `403` role permission or
separation-of-duties denial, `404` not found or other tenant, `409` state conflict (not approved,
already verified, sync refused, duplicate, last admin), `413` body too large, `422` validation,
`423` kill switch active, `500` unhandled error (generic message, details logged).
