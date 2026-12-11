from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import Request

from app.database import db, utc_now_iso
from app.security import mask_secret

logger = logging.getLogger(__name__)

_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "webhook_url",
)


def extract_client_ip(request: Request | None) -> str:
    """Extract real client IP considering common reverse-proxy headers."""
    if request is None:
        return ""
    for header in ("cf-connecting-ip", "x-forwarded-for", "x-real-ip"):
        val = (request.headers.get(header) or "").strip()
        if val:
            return val.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return str(request.client.host)[:64]
    return ""


def extract_user_agent(request: Request | None) -> str:
    if request is None:
        return ""
    return (request.headers.get("user-agent") or "").strip()[:250]


def get_actor_name(user_ctx: dict[str, Any] | None, default: str = "system") -> str:
    if not user_ctx:
        return default
    return str(user_ctx.get("u") or user_ctx.get("username") or default)


def sanitize_details(obj: Any, _depth: int = 0) -> Any:
    """Recursively mask sensitive fields before persisting audit detail JSON."""
    if _depth > 5:
        return str(obj)[:200]
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            key_lower = str(k).lower()
            if any(tok in key_lower for tok in _SENSITIVE_KEY_TOKENS):
                if isinstance(v, str) and v.strip():
                    cleaned[k] = mask_secret(v) if "url" in key_lower or "key" in key_lower else "***"
                else:
                    cleaned[k] = "***" if v else ""
            else:
                cleaned[k] = sanitize_details(v, _depth + 1)
        return cleaned
    if isinstance(obj, (list, tuple)):
        return [sanitize_details(item, _depth + 1) for item in obj[:50]]
    if isinstance(obj, str):
        return obj[:500]
    return obj


def record_sync_log(
    *,
    trigger_type: str,
    feed_id: int | None,
    feed_name: str,
    source_group: str = "",
    status: str = "ok",
    fetched_entries: int = 0,
    new_articles: int = 0,
    enriched_cves: int = 0,
    dispatched: int = 0,
    initial_sync_skipped: bool = False,
    duration_ms: int = 0,
    actor: str = "system",
    error_message: str = "",
) -> None:
    try:
        with db.connection() as conn:
            conn.execute(
                """
                INSERT INTO sync_logs (
                    trigger_type, feed_id, feed_name, source_group, status,
                    fetched_entries, new_articles, enriched_cves, dispatched,
                    initial_sync_skipped, duration_ms, actor, error_message, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (trigger_type or "manual_single")[:32],
                    feed_id,
                    (feed_name or "")[:160],
                    (source_group or "")[:80],
                    (status or "ok")[:24],
                    int(fetched_entries or 0),
                    int(new_articles or 0),
                    int(enriched_cves or 0),
                    int(dispatched or 0),
                    1 if initial_sync_skipped else 0,
                    max(0, int(duration_ms or 0)),
                    (actor or "system")[:80],
                    (error_message or "")[:500],
                    utc_now_iso(),
                ),
            )
    except Exception as exc:
        logger.warning("Failed to record sync_log: %s", exc)


def record_auth_log(
    *,
    event_type: str,
    username: str,
    status: str,
    request: Request | None = None,
    client_ip: str | None = None,
    user_agent: str | None = None,
    detail: str = "",
) -> None:
    try:
        ip = client_ip if client_ip is not None else extract_client_ip(request)
        ua = user_agent if user_agent is not None else extract_user_agent(request)
        with db.connection() as conn:
            conn.execute(
                """
                INSERT INTO auth_logs (
                    event_type, username, status, client_ip, user_agent, detail, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (event_type or "login")[:32],
                    (username or "")[:80],
                    (status or "success")[:24],
                    (ip or "")[:64],
                    (ua or "")[:250],
                    (detail or "")[:300],
                    utc_now_iso(),
                ),
            )
    except Exception as exc:
        logger.warning("Failed to record auth_log: %s", exc)


def record_audit_log(
    *,
    action: str,
    resource_type: str,
    resource_id: Any = "",
    resource_name: str = "",
    actor: str | None = None,
    user_ctx: dict[str, Any] | None = None,
    status: str = "success",
    request: Request | None = None,
    client_ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    try:
        actor_name = actor if actor is not None else get_actor_name(user_ctx, default="anonymous")
        ip = client_ip if client_ip is not None else extract_client_ip(request)
        safe_details = sanitize_details(details or {})
        with db.connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    actor, action, resource_type, resource_id, resource_name,
                    status, client_ip, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (actor_name or "anonymous")[:80],
                    (action or "")[:64],
                    (resource_type or "")[:40],
                    str(resource_id if resource_id is not None else "")[:80],
                    (resource_name or "")[:200],
                    (status or "success")[:24],
                    (ip or "")[:64],
                    json.dumps(safe_details, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
    except Exception as exc:
        logger.warning("Failed to record audit_log: %s", exc)


def record_bot_command_log(
    *,
    platform: str,
    command: str,
    raw_text: str,
    status: str = "ok",
    channel_ref: str = "",
    sender: str = "",
    response_preview: str = "",
    request: Request | None = None,
    client_ip: str | None = None,
    duration_ms: int = 0,
    error_message: str = "",
) -> None:
    try:
        ip = client_ip if client_ip is not None else extract_client_ip(request)
        with db.connection() as conn:
            conn.execute(
                """
                INSERT INTO bot_command_logs (
                    platform, channel_ref, sender, command, raw_text,
                    status, response_preview, client_ip, duration_ms, error_message, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (platform or "")[:24],
                    (channel_ref or "")[:120],
                    (sender or "")[:100],
                    (command or "")[:40],
                    (raw_text or "")[:300],
                    (status or "ok")[:24],
                    (response_preview or "")[:300],
                    (ip or "")[:64],
                    max(0, int(duration_ms or 0)),
                    (error_message or "")[:400],
                    utc_now_iso(),
                ),
            )
    except Exception as exc:
        logger.warning("Failed to record bot_command_log: %s", exc)
