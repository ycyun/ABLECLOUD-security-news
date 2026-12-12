from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import math
import re
import secrets
import threading
import time
from collections import deque
from typing import Any
from urllib.parse import urlparse

from fastapi import Cookie, HTTPException, UploadFile, status

from app.config import settings

logger = logging.getLogger(__name__)

SESSION_COOKIE_NAME = "vw_session"
SESSION_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days

SECRET_PREFIX = "enc:v1:"
_HKDF_SALT = b"vulnwatch-hkdf-salt-v1"
_HKDF_INFO = b"vulnwatch-db-secret-v1"

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_MULTI_WS_RE = re.compile(r"\s+")

_TG_BOT_URL_RE = re.compile(r"(https?://api\.telegram\.org/bot)[^/\s?#]+", re.IGNORECASE)
_TG_BOT_PATH_RE = re.compile(r"(/bot)\d+:[A-Za-z0-9_-]+")
_DISCORD_WEBHOOK_URL_RE = re.compile(
    r"(https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/)[^\s/?#]+",
    re.IGNORECASE,
)
_GENERIC_WEBHOOK_PATH_RE = re.compile(r"(/webhooks/\d+/)[^\s/?#]+", re.IGNORECASE)
_SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:token|key|apikey|api_key|secret|password|sig)=)[^&\s#]+",
    re.IGNORECASE,
)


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


_DUMMY_HASH, _DUMMY_SALT = hash_password("vulnwatch-dummy-timing-check")


def verify_login_password(user: dict[str, Any] | None, password: str) -> bool:
    """Verify login password with dummy scrypt execution when user is absent."""
    if user is None:
        verify_password(password, _DUMMY_HASH, _DUMMY_SALT)
        return False
    return verify_password(password, user["password_hash"], user["salt"])


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 64) -> bytes:
    effective_salt = salt if salt else (b"\x00" * 32)
    prk = hmac.new(effective_salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def _derive_secret_keys() -> tuple[bytes, bytes]:
    ikm = settings.get_session_secret().encode("utf-8")
    derived = _hkdf_sha256(ikm, _HKDF_SALT, _HKDF_INFO, 64)
    return derived[:32], derived[32:64]


def _xor_keystream(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        chunk_len = min(len(block), len(data) - offset)
        for idx in range(chunk_len):
            out[offset + idx] = data[offset + idx] ^ block[idx]
        offset += chunk_len
        counter += 1
    return bytes(out)


def encrypt_secret(plaintext: str | None) -> str:
    """Encrypt a DB secret using stdlib HKDF-SHA256 + Encrypt-then-MAC (enc:v1:...)."""
    if not plaintext:
        return ""
    if plaintext.startswith(SECRET_PREFIX):
        return plaintext
    enc_key, mac_key = _derive_secret_keys()
    nonce = secrets.token_bytes(16)
    ciphertext = _xor_keystream(enc_key, nonce, plaintext.encode("utf-8"))
    tag = hmac.new(mac_key, b"enc:v1:" + nonce + ciphertext, hashlib.sha256).digest()
    encoded = base64.urlsafe_b64encode(nonce + ciphertext + tag).decode("ascii")
    return SECRET_PREFIX + encoded


def decrypt_secret(stored: str | None) -> str:
    """Decrypt an enc:v1: DB secret (passing legacy plaintext through unchanged)."""
    if not stored:
        return ""
    if not stored.startswith(SECRET_PREFIX):
        return stored
    b64_part = stored[len(SECRET_PREFIX) :]
    try:
        padded = b64_part + "=" * (-len(b64_part) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError("암호화된 시크릿 형식이 올바르지 않습니다.") from exc
    if len(raw) < 48:
        raise ValueError("암호화된 시크릿 길이가 유효하지 않습니다.")
    nonce = raw[:16]
    tag = raw[-32:]
    ciphertext = raw[16:-32]
    enc_key, mac_key = _derive_secret_keys()
    expected_tag = hmac.new(mac_key, b"enc:v1:" + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("암호화된 시크릿 무결성 검증에 실패했습니다.")
    plaintext_bytes = _xor_keystream(enc_key, nonce, ciphertext)
    try:
        return plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("복호화된 시크릿 UTF-8 디코딩에 실패했습니다.") from exc


def decrypt_secret_safe(stored: str | None) -> str:
    """Decrypt a DB secret, returning '' with a warning log on tampering or key mismatch."""
    try:
        return decrypt_secret(stored)
    except ValueError as exc:
        logger.warning("Failed to decrypt stored secret (key mismatch or corrupted): %s", exc)
        return ""


def _sign(data: bytes) -> str:
    secret = settings.get_session_secret().encode("utf-8")
    sig = hmac.new(secret, data, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")


def create_session_token(user_id: int, username: str, token_version: int = 1) -> str:
    payload = {
        "uid": user_id,
        "u": username,
        "tv": int(token_version),
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = _sign(b64.encode("ascii"))
    return f"{b64}.{sig}"


def verify_session_token(token: str | None) -> dict[str, Any] | None:
    if not token or not isinstance(token, str) or "." not in token:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    b64, sig = parts
    try:
        expected = _sign(b64.encode("ascii"))
        if not hmac.compare_digest(sig, expected):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except (UnicodeEncodeError, UnicodeDecodeError, ValueError, TypeError):
        return None


def validate_session_against_db(token: str | None) -> dict[str, Any] | None:
    """Validate session token signature, expiration, DB user existence, and token_version."""
    payload = verify_session_token(token)
    if not payload:
        return None
    uid = payload.get("uid")
    tv = payload.get("tv")
    if uid is None or tv is None:
        return None
    try:
        uid_int = int(uid)
        tv_int = int(tv)
    except (TypeError, ValueError):
        return None

    from app.database import db

    user = db.get_user_by_id(uid_int)
    if user is None:
        return None
    if int(user.get("token_version", 1)) != tv_int:
        return None
    return {**payload, "u": user["username"]}


_FORBIDDEN_URL_CHARS = frozenset('<>|"`\\')


def _is_safe_http_url_chars(cleaned: str) -> bool:
    """Validate that a trimmed URL has no control/whitespace/markup chars and has an http(s) hostname."""
    if not cleaned:
        return False
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in cleaned):
        return False
    if any(c in _FORBIDDEN_URL_CHARS for c in cleaned):
        return False
    try:
        parsed = urlparse(cleaned)
    except Exception:
        return False
    return (
        parsed.scheme.lower() in {"http", "https"}
        and bool(parsed.netloc)
        and bool(parsed.hostname)
    )


def validate_http_url(url: str) -> str:
    """Allow only http:// or https:// URLs with a valid hostname and safe characters."""
    cleaned = url.strip() if isinstance(url, str) else ""
    if not _is_safe_http_url_chars(cleaned):
        raise ValueError("URL은 http:// 또는 https:// 형식이어야 합니다.")
    return cleaned


def sanitize_http_url(url: str | None) -> str:
    """Return url if it uses http:// or https:// with a valid hostname and safe characters, else ''."""
    cleaned = url.strip() if isinstance(url, str) else ""
    if not _is_safe_http_url_chars(cleaned):
        return ""
    return cleaned


def redact_sensitive_urls(text: str | None) -> str:
    """Redact bot tokens, webhook secrets, and sensitive query parameters from URLs/logs."""
    if not text:
        return ""
    out = _TG_BOT_URL_RE.sub(r"\1[REDACTED]", text)
    out = _TG_BOT_PATH_RE.sub(r"\1[REDACTED]", out)
    out = _DISCORD_WEBHOOK_URL_RE.sub(r"\1[REDACTED]", out)
    out = _GENERIC_WEBHOOK_PATH_RE.sub(r"\1[REDACTED]", out)
    out = _SENSITIVE_QUERY_RE.sub(r"\1[REDACTED]", out)
    return out


def sanitize_csv_cell(val: Any) -> str:
    """Escape leading formula characters to prevent CSV/spreadsheet formula injection."""
    if val is None:
        return ""
    s = str(val)
    if s.startswith(("=", "+", "-", "@", "\t", "\r", "\n")) or s.lstrip(" \t\r\n").startswith(
        ("=", "+", "-", "@")
    ):
        return "'" + s
    return s


async def read_upload_with_limit(
    file: UploadFile, max_bytes: int, chunk_size: int = 65536
) -> bytes:
    """Stream an uploaded file in chunks and abort with HTTP 413 if max_bytes is exceeded."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            limit_desc = (
                f"{max_bytes // (1024 * 1024)}MB"
                if max_bytes >= 1024 * 1024 and max_bytes % (1024 * 1024) == 0
                else f"{max_bytes} bytes"
            )
            raise HTTPException(
                status_code=413,
                detail=f"업로드 파일 크기가 허용 한도({limit_desc})를 초과했습니다.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    @staticmethod
    def _prune(dq: deque[float], cutoff: float) -> None:
        while dq and dq[0] <= cutoff:
            dq.popleft()

    def is_limited(self, key: str, max_attempts: int, window_sec: float) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            dq = self._buckets.get(key)
            if not dq:
                return False, 0
            self._prune(dq, cutoff)
            if not dq:
                self._buckets.pop(key, None)
                return False, 0
            if len(dq) >= max_attempts:
                retry_after = max(1, math.ceil(dq[0] + window_sec - now))
                return True, retry_after
            return False, 0

    def record_attempt(self, key: str, window_sec: float) -> None:
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                dq = deque()
                self._buckets[key] = dq
            else:
                self._prune(dq, cutoff)
            dq.append(now)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)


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

    payload = validate_session_against_db(vw_session)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="로그인이 필요합니다.",
        )
    return {**payload, "auth_enabled": True}
