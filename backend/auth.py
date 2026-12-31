"""Authentication, password hashing, signed bearer tokens, and RBAC for DroidCheck."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from .database import get_db
from .models import User

_ENV = os.getenv("DROIDCHECK_ENV", "development").lower()
_RAW_SECRET = os.getenv("DROIDCHECK_SECRET_KEY")
if _ENV == "production" and (not _RAW_SECRET or len(_RAW_SECRET) < 32):
    raise RuntimeError("DROIDCHECK_SECRET_KEY (min 32 chars) must be set in production")
_SECRET_KEY = (_RAW_SECRET or secrets.token_urlsafe(32)).encode("utf-8")
_TOKEN_TTL_SECONDS = int(os.getenv("DROIDCHECK_TOKEN_TTL", "3600"))
_TOKEN_ISSUER = "droidcheck-monitor"
_TOKEN_AUDIENCE = "droidcheck-api"
_bearer = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    try:
        salt_b64, dk_b64 = stored_hash.split("$", 1)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return hmac.compare_digest(actual, expected)


def create_access_token(user_id: str, org_id: str, role_name: str) -> str:
    """Create a short-lived HMAC-SHA256 signed bearer token."""
    payload = {
        "iss": _TOKEN_ISSUER,
        "aud": _TOKEN_AUDIENCE,
        "sub": user_id,
        "org": org_id,
        "role": role_name,
        "exp": int(time.time()) + _TOKEN_TTL_SECONDS,
    }
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = base64.urlsafe_b64encode(hmac.new(_SECRET_KEY, body.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return f"{body}.{sig}"


def decode_access_token(token: str) -> dict:
    """Verify and decode a signed bearer token."""
    try:
        body, sig = token.split(".", 1)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token format") from exc

    expected_sig = (
        base64.urlsafe_b64encode(hmac.new(_SECRET_KEY, body.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    )
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token signature")

    padded = body + "=" * (-len(body) % 4)
    payload = json.loads(base64.urlsafe_b64decode(padded))
    if payload.get("iss") != _TOKEN_ISSUER or payload.get("aud") != _TOKEN_AUDIENCE:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token claims")
    if payload.get("exp", 0) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    return payload


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the currently authenticated active user from the Bearer token."""
    if creds is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    payload = decode_access_token(creds.credentials)
    user = db.get(User, payload.get("sub"))
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    return user


def require_role(*allowed_roles: str):
    """Dependency enforcing role-based access control."""

    def _checker(user: User = Depends(get_current_user)) -> User:
        if user.role_name not in allowed_roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return user

    return _checker


def hash_token(raw_token: str) -> str:
    """Hash an enrollment or device token with SHA-256 for safe database storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
