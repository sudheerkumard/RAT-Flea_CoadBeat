"""Append-only, hash-chained audit logging."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditEvent, User, utcnow


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_hash(prev_hash: str, event: AuditEvent) -> str:
    body = "|".join(
        [
            prev_hash,
            str(event.tenant_id),
            event.actor_name,
            event.actor_role,
            event.action,
            event.resource_type,
            event.resource_id,
            event.summary,
            _canonical(event.metadata_json or {}),
            event.created_at.isoformat(),
        ]
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _sink_event(event: AuditEvent) -> None:
    try:
        from .config import get_settings

        settings = get_settings()
        payload = {
            "id": event.id,
            "tenant_id": event.tenant_id,
            "actor_name": event.actor_name,
            "actor_role": event.actor_role,
            "action": event.action,
            "resource_type": event.resource_type,
            "resource_id": event.resource_id,
            "summary": event.summary,
            "metadata": event.metadata_json,
            "prev_hash": event.prev_hash,
            "hash": event.hash,
            "created_at": event.created_at.isoformat(),
        }
        if settings.audit_sink_file or settings.audit_sink_url:
            path = settings.audit_sink_path
            if path is not None:
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("a", encoding="utf-8") as handle:
                    import json

                    handle.write(json.dumps(payload, default=str) + "\n")
        if settings.audit_sink_webhook:
            import httpx

            try:
                httpx.post(settings.audit_sink_webhook, json=payload, timeout=5)
            except Exception:
                pass
    except Exception:
        pass


def append_event(
    db: Session,
    *,
    tenant_id: int,
    actor: User | None,
    action: str,
    resource_type: str,
    resource_id: str | int,
    summary: str = "",
    metadata: dict[str, Any] | None = None,
    actor_name: str | None = None,
    actor_role: str | None = None,
    created_at: datetime | None = None,
) -> AuditEvent:
    last = db.scalars(select(AuditEvent).where(AuditEvent.tenant_id == tenant_id).order_by(AuditEvent.id.desc()).limit(1)).first()
    prev_hash = last.hash if last else "GENESIS"
    event = AuditEvent(
        tenant_id=tenant_id,
        actor_id=actor.id if actor else None,
        actor_name=actor.name if actor else (actor_name or "system"),
        actor_role=actor.role if actor else (actor_role or "system"),
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        summary=summary[:500],
        metadata_json=metadata or {},
        prev_hash=prev_hash,
        created_at=created_at or utcnow(),
    )
    event.hash = compute_hash(prev_hash, event)
    db.add(event)
    db.flush()
    _sink_event(event)
    return event


def verify_chain(db: Session, tenant_id: int) -> dict[str, Any]:
    events = list(db.scalars(select(AuditEvent).where(AuditEvent.tenant_id == tenant_id).order_by(AuditEvent.id.asc())).all())
    prev = "GENESIS"
    for index, event in enumerate(events):
        expected = compute_hash(prev, event)
        if event.prev_hash != prev or event.hash != expected:
            return {"valid": False, "checked": len(events), "first_invalid_id": event.id, "index": index}
        prev = event.hash
    return {"valid": True, "checked": len(events), "first_invalid_id": None, "index": None, "head": prev}
