"""Response serializers. Never expose password hashes or secrets."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import inspect

ISO_SUFFIX = "Z"


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat() + ISO_SUFFIX


def out(obj: Any, *, exclude: tuple[str, ...] = (), rename: dict[str, str] | None = None, include_none: bool = True, **extra: Any) -> dict[str, Any]:
    ren = rename or {}
    data: dict[str, Any] = {}
    for attr in inspect(obj).mapper.column_attrs:
        key = attr.key
        if key in exclude:
            continue
        value = getattr(obj, key)
        if isinstance(value, datetime):
            value = iso(value)
        if value is None and not include_none:
            continue
        data[ren.get(key, key)] = value
    data.update(extra)
    return data


def asset_out(asset: Any, **extra: Any) -> dict[str, Any]:
    data = out(asset, rename={"metadata_json": "metadata"})
    data.update(extra)
    return data


def user_out(user: Any, **extra: Any) -> dict[str, Any]:
    data = out(user, exclude=("password_hash",))
    data.update(extra)
    return data


def finding_out(finding: Any, asset: Any | None = None, **extra: Any) -> dict[str, Any]:
    data = out(finding)
    if asset is not None:
        data["asset"] = {
            "id": asset.id,
            "name": asset.name,
            "asset_type": asset.asset_type,
            "environment": asset.environment,
            "cloud_provider": asset.cloud_provider,
            "criticality": asset.criticality,
            "internet_exposed": asset.internet_exposed,
            "data_classification": asset.data_classification,
            "business_process": asset.business_process,
        }
    data.update(extra)
    return data


def audit_out(event: Any) -> dict[str, Any]:
    return out(event, rename={"metadata_json": "metadata"})


def policy_out(policy: Any) -> dict[str, Any]:
    return out(policy)
