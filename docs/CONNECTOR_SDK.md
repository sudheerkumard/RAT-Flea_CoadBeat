# Connector SDK and integration readiness

## Current state (read this first)

The lightweight profile ships **bundled demo feeds only**. No live third-party connector is
implemented. The `integrations` catalogue describes 27 connectors with the environment variables
each one needs. The platform never pretends a connector works:

- `status` is one of `demo_feed`, `configured_env_present`, `not_configured`.
- `live_connector` is always `false` in this build.
- `POST /integrations/{id}/check` checks environment variables and records a truthful health result (`demo_feed`, `credentials_present_not_verified`, or `not_configured` with missing names).
- `POST /integrations/{id}/sync` refreshes demo feeds and returns **409** for every other connector: "No live connector is implemented ... Nothing was imported."

## Connector contract (for future connectors)

A connector is a server-side module with one responsibility and an explicit, narrow scope.

```python
# backend/app/connectors/base.py (not yet created)
from dataclasses import dataclass
from typing import Any, Protocol

@dataclass(frozen=True)
class ConnectorSpec:
    key: str                 # matches integrations.key
    category: str            # source_control | cloud | siem | scanner | ticketing | chat | runtime
    mode: str                # "read_only" or "write_gated"
    required_env: list[str]
    scopes: list[str]        # least-privilege scopes requested from the vendor

class Connector(Protocol):
    spec: ConnectorSpec

    def check(self) -> dict[str, Any]:
        """Return {'ok': bool, 'detail': str, 'verified_at': iso} after a harmless authenticated call."""

    def sync(self, db, tenant) -> dict[str, Any]:
        """Import records into tenant-scoped tables. Return counts and provenance.

        Must be idempotent (upsert by external ID), must attach source/provenance,
        must not write audit events for every imported row (write one summary event),
        and must never import data that belongs to another tenant.
        """
```

### Rules every connector must follow

1. **Read-only by default.** Cloud, SIEM, scanner and source-control discovery connectors request read scopes. Write capabilities live in separate, narrowly scoped connectors and only for approval-gated actions.
2. **No merge capability.** A source-control connector may create a draft branch and a pull request for an approved proposal. It must never merge. CoadBeat has no merge route and must not add one without a second independent approval outside the platform.
3. **Secrets stay server-side.** Read credentials from environment variables (or a secret manager injected by the platform). Never return secret values from an API and never log request headers.
4. **Honest health.** `check()` must perform a real authenticated call to verify the connection before `status` becomes `configured`. A present environment variable is not proof of a working connection.
5. **Provenance.** Imported findings, assets and alerts carry `source`, external reference and a timestamp. Validation status starts as `not_tested`. Never mark imported scanner output as confirmed.
6. **Idempotent import.** Upsert by (`tenant_id`, external ID). A repeated sync must not duplicate findings or assets.
7. **Tenant binding.** Each connector instance is bound to one tenant configuration. Never read credentials or configuration from another tenant.
8. **Rate limits and retries.** Use bounded retries with backoff and record failures in `health`; do not fail silently.
9. **Egress allow-list.** Only the vendor API host required by the connector; no user-controlled URLs (SSRF protection).
10. **Tests.** Add route tests for: check with missing env, check with invalid credential, sync idempotency, tenant isolation, and refusal to write when policy denies.

## Enabling a connector after implementation

1. Implement `backend/app/connectors/<key>.py` against the contract and register it in a connector registry.
2. Add the connector to `REQUIRED_ENV` in `backend/app/api/routes_platform.py` if it needs variables.
3. Extend `_check_integration` and `sync_integration` to call the connector; keep demo feeds unchanged.
4. Set credentials in the server environment (never the database or repository).
5. Run `POST /api/v1/integrations/{id}/check`; proceed only when `health.last_result == "ok"` and `live == true`.
6. Document scopes requested, data imported and retention in the tenant record.

## Connector catalogue (27 entries)

Product family: `ratflea_devsec` (demo feed), `ratflea_pentest`, `ratflea_cortex` (demo feed), `ratflea_aishield` (demo feed).
Source control: `github`, `gitlab`, `azure_devops`, `bitbucket`. CI/CD: `jenkins`. Ticketing: `jira`, `servicenow`.
Collaboration: `slack`, `teams`. Cloud: `aws_security_hub`, `azure_defender`, `gcp_scc`.
SIEM/XDR: `wazuh`, `splunk`, `sentinel`, `crowdstrike`. Scanners: `trivy`, `semgrep`, `gitleaks`, `owasp_zap`, `sonarqube`.
Runtime: `kubernetes`, `container_registry`.

Variable names required by each connector are listed in `REQUIRED_ENV` (backend) and shown in
Integration Management. Examples: `GITHUB_TOKEN` + `GITHUB_REPOSITORY`; `AWS_SECURITY_HUB_REGION` +
`AWS_READONLY_ROLE_ARN`; `JIRA_BASE_URL` + `JIRA_EMAIL` + `JIRA_API_TOKEN`.
