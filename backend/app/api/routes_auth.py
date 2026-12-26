"""Authentication, session context and dashboard endpoints."""
from __future__ import annotations

import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__
from ..audit import append_event
from ..config import get_settings
from ..database import get_db
from ..identity import (
    create_reset_token,
    hash_reset_token,
    is_locked,
    login_rate_limiter,
    oidc_authorization_url,
    oidc_configured,
    oidc_exchange_code,
    oidc_role_from_claims,
    oidc_userinfo,
    create_oidc_state,
    record_login_attempt,
    register_failed_login,
    reset_failed_login,
    send_reset_email,
    totp_provisioning_uri,
    verify_totp,
)
from ..models import Tenant, User
from ..permissions import ROLE_LABELS, ROLE_PERMISSIONS
from ..schemas import (
    ChangePasswordIn,
    DemoLoginIn,
    LoginIn,
    MfaSetupConfirmIn,
    MfaVerifyIn,
    PasswordResetConfirmIn,
    PasswordResetRequestIn,
)
from ..security import (
    create_access_token,
    create_mfa_token,
    decode_access_token,
    decode_mfa_token,
    hash_password,
    verify_password,
)
from ..serializers import iso, user_out
from ..services.dashboard import build_dashboard
from ..services.seed import DEMO_SLUG
from .deps import get_current_user, get_tenant

router = APIRouter(prefix="/api/v1", tags=["auth"])


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _session_payload(user: User, tenant: Tenant, db: Session) -> dict:
    token, expires_in = create_access_token(user_id=user.id, tenant_id=user.tenant_id, role=user.role)
    user.last_login_at = datetime.now(timezone.utc).replace(tzinfo=None)
    reset_failed_login(user)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": user_out(user, role_label=ROLE_LABELS.get(user.role, user.role)),
        "tenant": {"id": tenant.id, "name": tenant.name, "slug": tenant.slug, "plan": tenant.plan, "is_demo": tenant.is_demo},
        "permissions": sorted(ROLE_PERMISSIONS.get(user.role, set())),
        "demo_mode": get_settings().demo_mode,
        "mfa_enabled": bool(user.mfa_enabled),
    }


@router.get("/auth/config")
def auth_config(db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    demo_users = []
    if settings.demo_mode:
        tenant = db.scalars(select(Tenant).where(Tenant.slug == DEMO_SLUG)).first()
        if tenant:
            users = db.scalars(
                select(User).where(User.tenant_id == tenant.id, User.is_active.is_(True), User.is_demo.is_(True)).order_by(User.id)
            ).all()
            demo_users = [{"id": u.id, "name": u.name, "email": u.email, "role": u.role, "role_label": ROLE_LABELS.get(u.role, u.role)} for u in users]
    return {
        "app_name": settings.app_name,
        "product_family": settings.product_family,
        "website": settings.website,
        "tagline": "Discover. Reason. Validate. Remediate. Verify.",
        "version": __version__,
        "environment": settings.environment,
        "auth_methods": ["local_password"] + (["oidc"] if oidc_configured() else []) + (["demo_workspace"] if settings.demo_mode else []),
        "demo_mode": settings.demo_mode,
        "demo_users": demo_users,
        "mfa": {"supported": True, "issuer": settings.mfa_issuer},
        "password_reset": {"supported": True, "ttl_minutes": settings.password_reset_ttl_minutes},
        "sso": {"oidc": "configured" if oidc_configured() else "not_configured", "saml": "not_configured"},
        "rate_limit": {"login_per_minute": settings.login_rate_limit_per_minute},
    }


@router.post("/auth/login")
def login(payload: LoginIn, request: Request, db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    ip = _client_ip(request)
    email = payload.email.strip().lower()
    if not login_rate_limiter.allow(f"login:{ip}:{email}", settings.login_rate_limit_per_minute):
        raise HTTPException(status_code=429, detail="Too many sign-in attempts. Try again later.")
    user = db.scalars(select(User).where(User.email == email)).first()
    if user is None or not user.is_active:
        record_login_attempt(db, email, ip, False, "unknown_or_inactive")
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if is_locked(user):
        record_login_attempt(db, email, ip, False, "locked")
        db.commit()
        raise HTTPException(status_code=423, detail="Account is temporarily locked. Try again later.")
    if not verify_password(payload.password, user.password_hash):
        register_failed_login(db, user, settings)
        record_login_attempt(db, email, ip, False, "bad_password")
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if user.mfa_enabled:
        if payload.mfa_code and verify_totp(user.totp_secret or "", payload.mfa_code):
            pass
        else:
            # Issue a short-lived MFA challenge token instead of a session.
            record_login_attempt(db, email, ip, True, "password_ok_mfa_pending")
            db.commit()
            return {"mfa_required": True, "mfa_token": create_mfa_token(user_id=user.id), "message": "Enter your authenticator code to finish signing in."}
    tenant = db.get(Tenant, user.tenant_id)
    if tenant is None:
        raise HTTPException(status_code=401, detail="Account tenant is unavailable.")
    record_login_attempt(db, email, ip, True, "success")
    append_event(db, tenant_id=tenant.id, actor=user, action="auth.login", resource_type="user", resource_id=user.id, summary="Local password sign-in.", metadata={"mfa": bool(user.mfa_enabled)})
    db.commit()
    return _session_payload(user, tenant, db)


@router.post("/auth/mfa/verify")
def mfa_verify(payload: MfaVerifyIn, request: Request, db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    ip = _client_ip(request)
    try:
        user_id = decode_mfa_token(payload.mfa_token)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired MFA challenge.")
    user = db.get(User, user_id)
    if user is None or not user.is_active or not user.mfa_enabled:
        raise HTTPException(status_code=401, detail="Invalid or expired MFA challenge.")
    if not verify_totp(user.totp_secret or "", payload.code):
        record_login_attempt(db, user.email, ip, False, "bad_mfa")
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid authenticator code.")
    tenant = db.get(Tenant, user.tenant_id)
    if tenant is None:
        raise HTTPException(status_code=401, detail="Account tenant is unavailable.")
    record_login_attempt(db, user.email, ip, True, "mfa_success")
    append_event(db, tenant_id=tenant.id, actor=user, action="auth.mfa_verified", resource_type="user", resource_id=user.id, summary="MFA code verified.")
    db.commit()
    return _session_payload(user, tenant, db)


@router.post("/auth/password-reset/request")
def password_reset_request(payload: PasswordResetRequestIn, request: Request, db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    ip = _client_ip(request)
    if not login_rate_limiter.allow(f"reset:{ip}", settings.login_rate_limit_per_minute):
        raise HTTPException(status_code=429, detail="Too many requests. Try again later.")
    email = payload.email.strip().lower()
    user = db.scalars(select(User).where(User.email == email)).first()
    generic = {"message": "If an account exists for that email, a reset link has been sent."}
    if user is None or not user.is_active or user.identity_provider != "local":
        return generic
    raw, hashed = create_reset_token()
    user.password_reset_token_hash = hashed
    from datetime import timedelta

    user.password_reset_expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=settings.password_reset_ttl_minutes)
    db.commit()
    reset_url = f"{os.getenv('COADBEAT_PUBLIC_URL', 'http://127.0.0.1:8080')}/reset-password?token={raw}"
    sent = send_reset_email(user.email, reset_url)
    if not sent and settings.environment == "development":
        generic["dev_reset_token"] = raw
        generic["dev_reset_url"] = reset_url
    append_event(db, tenant_id=user.tenant_id, actor=user, action="auth.password_reset_requested", resource_type="user", resource_id=user.id, summary="Password reset requested.")
    db.commit()
    return generic


@router.post("/auth/password-reset/confirm")
def password_reset_confirm(payload: PasswordResetConfirmIn, db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    hashed = hash_reset_token(payload.token)
    user = db.scalars(select(User).where(User.password_reset_token_hash == hashed)).first()
    if user is None or user.password_reset_expires_at is None:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token.")
    if user.password_reset_expires_at < datetime.now(timezone.utc).replace(tzinfo=None):
        raise HTTPException(status_code=400, detail="Invalid or expired reset token.")
    try:
        user.password_hash = hash_password(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    user.password_reset_token_hash = None
    user.password_reset_expires_at = None
    reset_failed_login(user)
    tenant = db.get(Tenant, user.tenant_id)
    append_event(db, tenant_id=user.tenant_id, actor=user, action="auth.password_reset_completed", resource_type="user", resource_id=user.id, summary="Password reset completed.")
    db.commit()
    return {"message": "Password updated. Sign in with the new password."}


@router.post("/auth/change-password")
def change_password(payload: ChangePasswordIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    try:
        user.password_hash = hash_password(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    tenant = db.get(Tenant, user.tenant_id)
    append_event(db, tenant_id=user.tenant_id, actor=user, action="auth.password_changed", resource_type="user", resource_id=user.id, summary="Password changed.")
    db.commit()
    return {"message": "Password updated."}


@router.post("/auth/mfa/setup")
def mfa_setup(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    if user.mfa_enabled:
        raise HTTPException(status_code=409, detail="MFA is already enabled.")
    secret = __import__("identity", fromlist=["generate_totp_secret"]).generate_totp_secret() if False else None
    from ..identity import generate_totp_secret

    secret = generate_totp_secret()
    user.totp_secret = secret
    db.commit()
    settings = get_settings()
    return {
        "secret": secret,
        "provisioning_uri": totp_provisioning_uri(secret, user.email, settings.mfa_issuer),
        "message": "Scan the QR code or enter the secret in your authenticator, then confirm with a code.",
    }


@router.post("/auth/mfa/confirm")
def mfa_confirm(payload: MfaSetupConfirmIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    if not user.totp_secret:
        raise HTTPException(status_code=400, detail="Start MFA setup first.")
    if not verify_totp(user.totp_secret, payload.code):
        raise HTTPException(status_code=400, detail="Invalid authenticator code.")
    user.mfa_enabled = True
    tenant = db.get(Tenant, user.tenant_id)
    append_event(db, tenant_id=user.tenant_id, actor=user, action="auth.mfa_enabled", resource_type="user", resource_id=user.id, summary="MFA enabled.")
    db.commit()
    return {"mfa_enabled": True, "message": "MFA enabled."}


@router.post("/auth/mfa/disable")
def mfa_disable(payload: MfaSetupConfirmIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    if not user.mfa_enabled:
        raise HTTPException(status_code=409, detail="MFA is not enabled.")
    if not verify_totp(user.totp_secret or "", payload.code):
        raise HTTPException(status_code=401, detail="Invalid authenticator code.")
    user.mfa_enabled = False
    user.totp_secret = None
    tenant = db.get(Tenant, user.tenant_id)
    append_event(db, tenant_id=user.tenant_id, actor=user, action="auth.mfa_disabled", resource_type="user", resource_id=user.id, summary="MFA disabled.")
    db.commit()
    return {"mfa_enabled": False, "message": "MFA disabled."}


# ---------------------------------------------------------------------------
# OIDC
# ---------------------------------------------------------------------------

@router.get("/auth/oidc/start")
def oidc_start(request: Request, redirect_after: str | None = None, db: Session = Depends(get_db)):
    if not oidc_configured():
        raise HTTPException(status_code=404, detail="OIDC is not configured.")
    state_rec = create_oidc_state(db, redirect_after)
    db.commit()
    url = oidc_authorization_url(state_rec.state, state_rec.nonce, state_rec.code_verifier)
    return {"authorization_url": url, "state": state_rec.state}


@router.get("/auth/oidc/callback")
def oidc_callback(code: str, state: str, db: Session = Depends(get_db)):
    from ..models import OidcState

    rec = db.scalars(select(OidcState).where(OidcState.state == state)).first()
    if rec is None or rec.expires_at < datetime.now(timezone.utc).replace(tzinfo=None):
        raise HTTPException(status_code=400, detail="Invalid or expired OIDC state.")
    try:
        token_data = oidc_exchange_code(code, rec.code_verifier)
    except Exception:
        raise HTTPException(status_code=400, detail="OIDC token exchange failed.")
    access_token = token_data.get("access_token")
    if not access_token:
        raise HTTPException(status_code=400, detail="OIDC token response missing access token.")
    claims = oidc_userinfo(access_token)
    email = (claims.get("email") or "").strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail="OIDC userinfo did not include an email.")
    sub = str(claims.get("sub") or "")
    name = claims.get("name") or claims.get("preferred_username") or email
    user = db.scalars(select(User).where(User.email == email)).first()
    settings = get_settings()
    if user is None:
        # Auto-provision in a default tenant? Require existing tenant; for demo, attach to first tenant.
        tenant = db.scalars(select(Tenant).order_by(Tenant.id)).first()
        if tenant is None:
            raise HTTPException(status_code=400, detail="No tenant available for provisioning.")
        user = User(tenant_id=tenant.id, email=email, name=name, role="security_analyst", password_hash=None, is_active=True, identity_provider="oidc", external_subject=sub)
        db.add(user)
        db.flush()
    else:
        user.identity_provider = "oidc"
        user.external_subject = sub
        if not user.is_active:
            raise HTTPException(status_code=403, detail="Account is inactive.")
    tenant = db.get(Tenant, user.tenant_id)
    if tenant is None:
        raise HTTPException(status_code=400, detail="Account tenant is unavailable.")
    # Role mapping from claims (only if claim present).
    mapped_role = oidc_role_from_claims(claims)
    if mapped_role and mapped_role in ROLE_LABELS if False else False:
        pass
    # Apply role mapping only when the claim explicitly contains a recognised role.
    claim_roles = claims.get(settings.oidc_role_claim)
    role_list = claim_roles if isinstance(claim_roles, list) else ([claim_roles] if claim_roles else [])
    recognised = [r for r in role_list if r in ROLE_LABELS]
    if recognised:
        user.role = recognised[0]
    append_event(db, tenant_id=tenant.id, actor=user, action="auth.oidc_login", resource_type="user", resource_id=user.id, summary="OIDC sign-in.")
    db.delete(rec)
    db.commit()
    session = _session_payload(user, tenant, db)
    db.commit()
    # Redirect to frontend with token in fragment.
    frontend = os.getenv("COADBEAT_FRONTEND_URL", "http://127.0.0.1:8080")
    return RedirectResponse(url=f"{frontend}/auth/callback#access_token={session['access_token']}", status_code=302)


@router.get("/auth/demo-users")
def demo_users(db: Session = Depends(get_db)) -> dict:
    if not get_settings().demo_mode:
        raise HTTPException(status_code=404, detail="Demo workspace access is disabled.")
    tenant = db.scalars(select(Tenant).where(Tenant.slug == DEMO_SLUG)).first()
    if tenant is None:
        return {"users": []}
    users = db.scalars(
        select(User).where(User.tenant_id == tenant.id, User.is_active.is_(True), User.is_demo.is_(True)).order_by(User.id)
    ).all()
    return {"users": [{"id": u.id, "name": u.name, "email": u.email, "role": u.role, "role_label": ROLE_LABELS.get(u.role, u.role)} for u in users]}


@router.post("/auth/demo")
def demo_login(payload: DemoLoginIn, db: Session = Depends(get_db)) -> dict:
    if not get_settings().demo_mode:
        raise HTTPException(status_code=403, detail="Demo workspace access is disabled in this environment.")
    tenant = db.scalars(select(Tenant).where(Tenant.slug == DEMO_SLUG)).first()
    if tenant is None:
        raise HTTPException(status_code=404, detail="The demonstration workspace is not seeded.")
    user = db.scalars(
        select(User).where(User.tenant_id == tenant.id, User.role == payload.role, User.is_active.is_(True), User.is_demo.is_(True)).order_by(User.id)
    ).first()
    if user is None:
        raise HTTPException(status_code=404, detail="No demonstration user exists for that role.")
    append_event(db, tenant_id=tenant.id, actor=user, action="auth.demo_login", resource_type="user", resource_id=user.id, summary=f"Demo session opened as {ROLE_LABELS.get(user.role, user.role)}. Demonstration data only.")
    db.commit()
    return _session_payload(user, tenant, db)


@router.get("/auth/me")
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    tenant = get_tenant(db, user)
    return {
        "user": user_out(user, role_label=ROLE_LABELS.get(user.role, user.role)),
        "tenant": {"id": tenant.id, "name": tenant.name, "slug": tenant.slug, "plan": tenant.plan, "is_demo": tenant.is_demo},
        "permissions": sorted(ROLE_PERMISSIONS.get(user.role, set())),
        "demo_mode": get_settings().demo_mode,
        "mfa_enabled": bool(user.mfa_enabled),
    }


@router.get("/dashboard")
def dashboard(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    tenant = get_tenant(db, user)
    return build_dashboard(db, tenant)
