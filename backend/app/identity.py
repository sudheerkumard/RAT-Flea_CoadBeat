"""Identity helpers for OIDC, MFA, password reset and login throttling."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import smtplib
import struct
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlencode

import httpx
from sqlalchemy.orm import Session

from .config import get_settings
from .models import LoginAttempt, OidcState, User


# ---------------------------------------------------------------------------
# TOTP (RFC 6238)
# ---------------------------------------------------------------------------

def generate_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def _totp_code(secret: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    if not secret or not code or not code.isdigit():
        return False
    now = int(time.time())
    step = 30
    counter = now // step
    for delta in range(-window, window + 1):
        if hmac.compare_digest(_totp_code(secret, counter + delta), code.strip()):
            return True
    return False


def totp_provisioning_uri(secret: str, email: str, issuer: str) -> str:
    label = f"{issuer}:{email}"
    params = {"secret": secret, "issuer": issuer, "algorithm": "SHA256", "digits": "6", "period": "30"}
    return f"otpauth://totp/{label}?{urlencode(params)}"


# ---------------------------------------------------------------------------
# Password reset tokens
# ---------------------------------------------------------------------------

def hash_reset_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_reset_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, hash_reset_token(raw)


def send_reset_email(email: str, reset_url: str) -> bool:
    settings = get_settings()
    if not settings.smtp_host:
        return False
    msg = EmailMessage()
    msg["Subject"] = "Reset your RAT Flea CoadBeat password"
    msg["From"] = settings.smtp_from
    msg["To"] = email
    msg.set_content(f"Use this link to reset your password (valid for {settings.password_reset_ttl_minutes} minutes):\n\n{reset_url}\n\nIf you did not request this, ignore this email.")
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
            if settings.smtp_use_tls:
                server.starttls()
            if settings.smtp_username:
                server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(msg)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

class RateLimiter:
    def __init__(self) -> None:
        self._buckets: dict[str, list[float]] = {}

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> bool:
        now = time.monotonic()
        bucket = self._buckets.setdefault(key, [])
        cutoff = now - window_seconds
        bucket[:] = [t for t in bucket if t > cutoff]
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True


login_rate_limiter = RateLimiter()


def record_login_attempt(db: Session, email: str, ip: str, success: bool, reason: str = "") -> None:
    db.add(LoginAttempt(email=email, ip_address=ip, success=success, reason=reason))
    db.flush()


def is_locked(user: User | None) -> bool:
    if user is None or user.locked_until is None:
        return False
    return user.locked_until > datetime.now(timezone.utc).replace(tzinfo=None)


def register_failed_login(db: Session, user: User | None, settings) -> None:
    if user is None:
        return
    user.failed_login_count = (user.failed_login_count or 0) + 1
    if user.failed_login_count >= settings.login_lockout_threshold:
        user.locked_until = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=settings.login_lockout_minutes)


def reset_failed_login(user: User | None) -> None:
    if user is None:
        return
    user.failed_login_count = 0
    user.locked_until = None


# ---------------------------------------------------------------------------
# OIDC
# ---------------------------------------------------------------------------

def oidc_configured() -> bool:
    s = get_settings()
    return bool(s.oidc_enabled and s.oidc_issuer and s.oidc_client_id and s.oidc_redirect_uri)


def _oidc_discovery() -> dict[str, Any]:
    s = get_settings()
    url = s.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration"
    with httpx.Client(timeout=10) as client:
        res = client.get(url)
        res.raise_for_status()
        return res.json()


def oidc_authorization_url(state: str, nonce: str, code_verifier: str) -> str:
    discovery = _oidc_discovery()
    s = get_settings()
    params = {
        "response_type": "code",
        "client_id": s.oidc_client_id,
        "redirect_uri": s.oidc_redirect_uri,
        "scope": s.oidc_scopes,
        "state": state,
        "nonce": nonce,
        "code_challenge": _pkce_challenge(code_verifier),
        "code_challenge_method": "S256",
    }
    return discovery["authorization_endpoint"] + "?" + urlencode(params)


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def oidc_exchange_code(code: str, code_verifier: str) -> dict[str, Any]:
    discovery = _oidc_discovery()
    s = get_settings()
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": s.oidc_redirect_uri,
        "client_id": s.oidc_client_id,
        "code_verifier": code_verifier,
    }
    if s.oidc_client_secret:
        data["client_secret"] = s.oidc_client_secret
    with httpx.Client(timeout=15) as client:
        res = client.post(discovery["token_endpoint"], data=data)
        res.raise_for_status()
        return res.json()


def oidc_userinfo(access_token: str) -> dict[str, Any]:
    discovery = _oidc_discovery()
    with httpx.Client(timeout=10) as client:
        res = client.get(discovery["userinfo_endpoint"], headers={"Authorization": f"Bearer {access_token}"})
        res.raise_for_status()
        return res.json()


def oidc_role_from_claims(claims: dict[str, Any]) -> str:
    s = get_settings()
    claim = claims.get(s.oidc_role_claim)
    roles = claim if isinstance(claim, list) else [claim] if claim else []
    allowed = {"platform_admin", "security_architect", "security_analyst", "developer", "cloud_engineer", "remediation_approver", "compliance_auditor", "executive_readonly"}
    for r in roles:
        if r in allowed:
            return str(r)
    return "security_analyst"


def create_oidc_state(db: Session, redirect_after: str | None = None) -> OidcState:
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    expires = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=10)
    record = OidcState(state=state, nonce=nonce, code_verifier=verifier, redirect_after=redirect_after, expires_at=expires)
    db.add(record)
    db.flush()
    return record
