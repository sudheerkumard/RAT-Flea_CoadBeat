"""API authentication and authorization dependencies."""
from __future__ import annotations

from collections.abc import Callable

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Tenant, User
from ..permissions import has_permission
from ..security import decode_access_token

bearer = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.", headers={"WWW-Authenticate": "Bearer"})
    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=401, detail="Session expired. Sign in again.") from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid session token.") from exc
    try:
        user_id = int(payload.get("sub", "0"))
        tenant_id = int(payload.get("tid", "0"))
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=401, detail="Invalid session token.") from exc
    user = db.get(User, user_id)
    if user is None or not user.is_active or user.tenant_id != tenant_id:
        raise HTTPException(status_code=401, detail="Account is inactive or no longer valid for this tenant.")
    request.state.tenant_id = user.tenant_id
    try:
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            db.execute(__import__("sqlalchemy").text("SET LOCAL app.tenant_id = :tid"), {"tid": str(user.tenant_id)})
    except Exception:
        pass
    return user


def require_perm(permission: str) -> Callable[..., User]:
    def dependency(user: User = Depends(get_current_user)) -> User:
        if not has_permission(user.role, permission):
            raise HTTPException(status_code=403, detail=f"Your role ({user.role}) does not have permission '{permission}'.")
        return user

    return dependency


def get_tenant(db: Session, user: User) -> Tenant:
    tenant = db.get(Tenant, user.tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    return tenant


def owned_or_404(db: Session, model: type, object_id: int, user: User, label: str = "Record"):
    obj = db.get(model, object_id)
    if obj is None or getattr(obj, "tenant_id", None) != user.tenant_id:
        raise HTTPException(status_code=404, detail=f"{label} not found.")
    return obj
