"""Live read-only Wazuh alert connector.

Reads alerts from the Wazuh indexer over HTTPS with HTTP basic auth. The Wazuh
indexer stores alerts in the ``wazuh-alerts-*`` indices. The Wazuh manager API
(port 55000) has no alerts endpoint in Wazuh 4.8 and later, so it is not used.

Rules this connector follows (see docs/CONNECTOR_SDK.md):
- Read only. It never writes to Wazuh and never calls a write or active-response endpoint.
- Credentials come from server environment variables only and are never returned or logged.
- ``check`` makes a real authenticated call to the indexer.
- ``sync`` is idempotent: alerts are upserted by (tenant, source, external ID).
- One Wazuh instance belongs to one tenant through WAZUH_TENANT_SLUG.
- Imported alerts start as ``open`` with no recommended actions. Nothing is marked validated.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Alert, Asset, Integration, Tenant, utcnow

CONNECTOR_KEY = "wazuh"
LIVE_KEYS = frozenset({CONNECTOR_KEY})
SOURCE_LABEL = "Wazuh"
REQUIRED_ENV = [
    "WAZUH_INDEXER_URL",
    "WAZUH_INDEXER_USER",
    "WAZUH_INDEXER_PASSWORD",
    "WAZUH_TENANT_SLUG",
]
ALERT_INDEX = "wazuh-alerts-*"
DEFAULT_LIMIT = 200
MAX_LIMIT = 1000
TIMEOUT_SECONDS = 15.0


class WazuhError(Exception):
    """A connector failure with a safe message. The message never contains secrets."""

    def __init__(self, message: str, *, status_code: int = 502, result: str = "error") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.result = result


def _as_int(value: str | None, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def missing_env() -> list[str]:
    return [name for name in REQUIRED_ENV if not os.getenv(name, "").strip()]


def _base_url() -> str:
    url = os.getenv("WAZUH_INDEXER_URL", "").strip().rstrip("/")
    if url and not url.startswith(("https://", "http://")):
        raise WazuhError("WAZUH_INDEXER_URL must start with https:// or http://.")
    return url


def _verify_tls() -> bool:
    return os.getenv("WAZUH_INDEXER_VERIFY_TLS", "true").strip().lower() not in {"0", "false", "no", "off"}


def _client() -> httpx.Client:
    """Build the HTTP client. Tests replace this function with a mock transport client."""
    return httpx.Client(
        base_url=_base_url(),
        auth=(os.getenv("WAZUH_INDEXER_USER", "").strip(), os.getenv("WAZUH_INDEXER_PASSWORD", "")),
        verify=_verify_tls(),
        timeout=TIMEOUT_SECONDS,
        follow_redirects=False,
    )


def _request(client: httpx.Client, method: str, path: str, **kwargs: Any) -> httpx.Response:
    try:
        return client.request(method, path, **kwargs)
    except httpx.TimeoutException as exc:
        raise WazuhError("The Wazuh indexer did not answer before the timeout.") from exc
    except httpx.HTTPError as exc:
        raise WazuhError("Could not reach the Wazuh indexer. Check WAZUH_INDEXER_URL and network access.") from exc


def _tenant_bound(tenant: Tenant | None) -> tuple[bool, str]:
    expected = os.getenv("WAZUH_TENANT_SLUG", "").strip()
    if not expected:
        return False, "WAZUH_TENANT_SLUG is not set. Set it to the slug of the tenant that owns this Wazuh instance."
    if tenant is not None and tenant.slug != expected:
        return False, "This Wazuh connector is bound to a different tenant. Nothing was imported or changed."
    return True, ""


def check(tenant: Tenant | None = None) -> dict[str, Any]:
    """Make a real authenticated call to the Wazuh indexer and report the result."""
    missing = missing_env()
    if missing:
        return {
            "ok": False,
            "last_result": "not_configured",
            "missing_env": missing,
            "detail": "Required environment variables are missing: " + ", ".join(missing) + ".",
        }
    bound, reason = _tenant_bound(tenant)
    if not bound:
        return {"ok": False, "last_result": "wrong_tenant", "detail": reason}
    try:
        with _client() as client:
            res = _request(client, "GET", "/")
    except WazuhError as exc:
        return {"ok": False, "last_result": "error", "detail": str(exc)}
    if res.status_code in (401, 403):
        return {
            "ok": False,
            "last_result": "auth_failed",
            "detail": f"The Wazuh indexer rejected the credentials (HTTP {res.status_code}). Check WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD.",
        }
    if res.status_code != 200:
        return {
            "ok": False,
            "last_result": "error",
            "detail": f"The Wazuh indexer answered HTTP {res.status_code} at WAZUH_INDEXER_URL. Check the URL and port (default 9200).",
        }
    try:
        body = res.json()
    except ValueError:
        body = None
    if not isinstance(body, dict) or "version" not in body:
        return {
            "ok": False,
            "last_result": "error",
            "detail": "The server at WAZUH_INDEXER_URL did not answer like a Wazuh indexer. Check the URL and port (default 9200).",
        }
    version = str((body.get("version") or {}).get("number", "unknown"))
    cluster = str(body.get("cluster_name", "unknown cluster"))
    return {
        "ok": True,
        "last_result": "ok",
        "detail": f"Connected to Wazuh indexer '{cluster}' (version {version}).",
        "cluster": cluster,
        "version": version,
    }


def _severity(level: int) -> str:
    """Map a Wazuh rule level to a CoadBeat alert severity."""
    if level >= 10:
        return "critical"
    if level >= 7:
        return "high"
    if level >= 4:
        return "medium"
    return "low"


def _parse_time(value: Any) -> datetime:
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
            return parsed
        except ValueError:
            pass
    return utcnow()


def _total_from(payload: dict[str, Any]) -> int:
    total = (payload.get("hits") or {}).get("total")
    if isinstance(total, dict):
        return int(total.get("value") or 0)
    if isinstance(total, int):
        return total
    return 0


def sync(db: Session, tenant: Tenant, integration: Integration) -> dict[str, Any]:
    """Import alerts from the Wazuh indexer for one tenant. Upserts by external ID."""
    missing = missing_env()
    if missing:
        raise WazuhError(
            "The Wazuh connector is not configured. Set: " + ", ".join(missing) + ".",
            status_code=409,
            result="not_configured",
        )
    bound, reason = _tenant_bound(tenant)
    if not bound:
        raise WazuhError(reason, status_code=409, result="wrong_tenant")

    min_level = max(_as_int(os.getenv("WAZUH_MIN_LEVEL"), 0), 0)
    limit = min(max(_as_int(os.getenv("WAZUH_SYNC_LIMIT"), DEFAULT_LIMIT), 1), MAX_LIMIT)
    query = {
        "size": limit,
        "sort": [{"timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"bool": {"filter": [{"range": {"rule.level": {"gte": min_level}}}]}},
    }
    try:
        with _client() as client:
            res = _request(client, "POST", f"/{ALERT_INDEX}/_search", json=query)
    except WazuhError as exc:
        raise WazuhError(str(exc), status_code=502, result="error") from exc
    if res.status_code in (401, 403):
        raise WazuhError(
            f"The Wazuh indexer rejected the credentials (HTTP {res.status_code}). Check WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD.",
            status_code=502,
            result="auth_failed",
        )
    if res.status_code == 404:
        raise WazuhError(
            "The Wazuh indexer has no alerts index yet. Generate Wazuh alerts first, then sync again.",
            status_code=502,
            result="error",
        )
    if res.status_code != 200:
        raise WazuhError(f"The Wazuh indexer answered HTTP {res.status_code}. Nothing was imported.", status_code=502, result="error")
    try:
        payload = res.json()
    except ValueError as exc:
        raise WazuhError("The Wazuh indexer answer was not valid JSON. Nothing was imported.") from exc
    hits = (payload.get("hits") or {}).get("hits") or []
    if not isinstance(hits, list):
        raise WazuhError("The Wazuh indexer answer did not contain an alert list. Nothing was imported.")

    now = utcnow()
    existing = {
        alert.external_id: alert
        for alert in db.scalars(
            select(Alert).where(Alert.tenant_id == tenant.id, Alert.source == SOURCE_LABEL)
        ).all()
    }
    assets_by_name = {
        asset.name.lower(): asset.id
        for asset in db.scalars(select(Asset).where(Asset.tenant_id == tenant.id)).all()
    }

    created = updated = skipped = 0
    for hit in hits:
        if not isinstance(hit, dict):
            skipped += 1
            continue
        source = hit.get("_source") if isinstance(hit.get("_source"), dict) else {}
        rule = source.get("rule") if isinstance(source.get("rule"), dict) else {}
        agent = source.get("agent") if isinstance(source.get("agent"), dict) else {}
        data = source.get("data") if isinstance(source.get("data"), dict) else {}
        external_id = str(hit.get("_id") or source.get("id") or "").strip()[:120]
        if not external_id:
            skipped += 1
            continue
        rule_id = str(rule.get("id", "") or "")
        level = _as_int(str(rule.get("level", 0)), 0)
        agent_name = str(agent.get("name", "") or "")
        title = (str(rule.get("description", "") or "") or f"Wazuh rule {rule_id or 'unknown'}")[:260]
        timestamp_raw = source.get("timestamp")
        seen_at = _parse_time(timestamp_raw)
        full_log = str(source.get("full_log", "") or "")
        description = (full_log or title)[:4000]
        extra = {
            "rule_id": rule_id,
            "rule_level": level,
            "rule_groups": rule.get("groups") if isinstance(rule.get("groups"), list) else [],
            "mitre": rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {},
            "agent_id": str(agent.get("id", "") or ""),
            "agent_name": agent_name,
            "agent_ip": str(agent.get("ip", "") or ""),
            "location": str(source.get("location", "") or ""),
            "source_ip": str(data.get("srcip", "") or ""),
            "wazuh_timestamp": str(timestamp_raw or ""),
            "wazuh_index": str(hit.get("_index", "") or ""),
            "connector": CONNECTOR_KEY,
            "imported_at": now.isoformat() + "Z",
        }
        asset_id = assets_by_name.get(agent_name.lower()) if agent_name else None
        current = existing.get(external_id)
        if current is not None:
            merged = dict(current.details or {})
            merged.update(extra)
            current.title = title
            current.severity = _severity(level)
            current.description = description
            current.details = merged
            if current.asset_id is None and asset_id is not None:
                current.asset_id = asset_id
            current.updated_at = now
            updated += 1
            continue
        alert = Alert(
            tenant_id=tenant.id,
            source=SOURCE_LABEL,
            external_id=external_id,
            title=title,
            severity=_severity(level),
            status="open",
            asset_id=asset_id,
            description=description,
            details=extra,
            timeline=[
                {
                    "at": now.isoformat() + "Z",
                    "event": "Imported from Wazuh",
                    "detail": f"Wazuh rule {rule_id or 'unknown'} (level {level}) from agent {agent_name or 'unknown'}. Read-only import; not validated.",
                }
            ],
            recommended_actions=[],
            created_at=seen_at,
            updated_at=now,
        )
        db.add(alert)
        existing[external_id] = alert
        created += 1

    integration.last_sync_at = now
    return {
        "fetched": len(hits),
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "min_level": min_level,
        "limit": limit,
        "total_available": _total_from(payload),
    }
