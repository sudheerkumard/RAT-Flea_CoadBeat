"""Local authentication primitives: scrypt password hashing and JWT sessions."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from .config import get_settings

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def hash_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, encoded: str | None) -> bool:
    if not encoded:
        return False
    try:
        scheme, n, r, p, salt_b64, digest_b64 = encoded.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def unusable_password() -> str:
    """A random hash for accounts that must not use password login (for example demo accounts)."""
    return hash_password(secrets.token_urlsafe(32))


def create_mfa_token(*, user_id: int) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=5)
    payload = {"sub": str(user_id), "purpose": "mfa", "iat": int(now.timestamp()), "exp": int(expires.timestamp()), "iss": "rat-flea-coadbeat"}
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_mfa_token(token: str) -> int:
    settings = get_settings()
    payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"], issuer="rat-flea-coadbeat")
    if payload.get("purpose") != "mfa":
        raise jwt.PyJWTError("not an mfa token")
    return int(payload["sub"])


def create_access_token(*, user_id: int, tenant_id: int, role: str) -> tuple[str, int]:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.jwt_ttl_minutes)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "tid": tenant_id,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "iss": "rat-flea-coadbeat",
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    return token, int((expires - now).total_seconds())


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"], issuer="rat-flea-coadbeat")
