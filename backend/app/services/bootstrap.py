"""Create the first administrator for a deployment without demo mode."""
from __future__ import annotations

import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..audit import append_event
from ..config import Settings
from ..models import Tenant, User
from ..security import hash_password

logger = logging.getLogger("coadbeat")

DEFAULT_TENANT_SLUG = "default"


def ensure_bootstrap_admin(db: Session, settings: Settings) -> User | None:
    """Create one platform_admin when the email does not exist yet.

    Does nothing when the email or password is not set.
    Returns the new user, or None when no user was created.
    """
    email = settings.bootstrap_admin_email.strip().lower()
    password = settings.bootstrap_admin_password
    if not email or not password:
        return None

    existing = db.scalars(select(User).where(User.email == email)).first()
    if existing is not None:
        return None

    tenant = db.scalars(select(Tenant).where(Tenant.slug == DEFAULT_TENANT_SLUG)).first()
    if tenant is None:
        tenant_count = db.scalar(select(func.count()).select_from(Tenant)) or 0
        if tenant_count == 0:
            tenant = Tenant(name="RAT Flea CoadBeat", slug=DEFAULT_TENANT_SLUG, plan="enterprise_lite", is_demo=False)
            db.add(tenant)
            db.flush()
        else:
            tenant = db.scalars(select(Tenant).order_by(Tenant.id)).first()
    if tenant is None:
        return None

    user = User(
        tenant_id=tenant.id,
        email=email,
        name=settings.bootstrap_admin_name.strip() or "Platform Administrator",
        role="platform_admin",
        password_hash=hash_password(password),
        is_active=True,
        is_demo=False,
    )
    db.add(user)
    db.flush()
    append_event(
        db,
        tenant_id=tenant.id,
        actor=user,
        action="user.bootstrap",
        resource_type="user",
        resource_id=user.id,
        summary=f"Bootstrap administrator {email} created.",
        metadata={"role": "platform_admin"},
    )
    db.commit()
    db.refresh(user)
    logger.info("Bootstrap administrator created for tenant %s", tenant.slug)
    return user
