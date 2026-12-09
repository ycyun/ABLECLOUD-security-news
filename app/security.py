from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from fastapi import Cookie, HTTPException, status

from app.config import settings

SESSION_COOKIE_NAME = "vw_session"
SESSION_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_MULTI_WS_RE = re.compile(r"\s+")


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """Hash a password with scrypt and a random 16-byte hex salt."""
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt.encode("utf-8"),
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return base64.b64encode(dk).decode("ascii"), salt


def verify_password(password: str, password_hash: str, salt: str) -> bool:
    computed, _ = hash_password(password, salt)
    return hmac.compare_digest(computed, password_hash)


def _sign(data: bytes) -> str:
    secret = settings.get_session_secret().encode("utf-8")
    sig = hmac.new(secret, data, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")


def create_session_token(user_id: int, username: str) -> str:
    payload = {
        "uid": user_id,
        "u": username,
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = _sign(b64.encode("ascii"))
    return f"{b64}.{sig}"


def verify_session_token(token: str | None) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    b64, sig = parts
    expected = _sign(b64.encode("ascii"))
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def validate_http_url(url: str) -> str:
    """Allow only http:// or https:// URLs with a valid hostname."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL은 http:// 또는 https:// 형식이어야 합니다.")
    return cleaned


def strip_html(raw: str | None, max_len: int = 1200) -> str:
    if not raw:
        return ""
    text = html.unescape(_HTML_TAG_RE.sub(" ", raw))
    text = _MULTI_WS_RE.sub(" ", text).strip()
    if max_len and len(text) > max_len:
        return text[: max_len - 1].rstrip() + "…"
    return text


def escape_html(text: str | None) -> str:
    return html.escape(text or "", quote=True)


def mask_secret(value: str | None) -> str:
    """Return a masked preview of a token or webhook URL for safe UI display."""
    if not value:
        return ""
    val = value.strip()
    if len(val) <= 8:
        return "*" * len(val)
    if val.startswith(("http://", "https://")):
        parsed = urlparse(val)
        tail = val[-6:]
        return f"{parsed.scheme}://{parsed.netloc}/•••••{tail}"
    return f"{val[:4]}••••••{val[-4:]}"


def is_masked_placeholder(value: str | None) -> bool:
    return bool(value and "••••" in value)


def require_auth(vw_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME)) -> dict[str, Any]:
    """FastAPI dependency enforcing authentication when auth_enabled is true."""
    from app.database import db

    auth_enabled = db.get_setting("auth_enabled", "true").lower() == "true"
    if not auth_enabled:
        return {"uid": 0, "u": "anonymous", "auth_enabled": False}

    if not db.has_any_user():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="초기 관리자 계정 설정이 필요합니다.",
        )

    payload = verify_session_token(vw_session)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="로그인이 필요합니다.",
        )
    return {**payload, "auth_enabled": True}
