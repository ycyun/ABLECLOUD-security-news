from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Request

from app.database import db, utc_now_iso
from app.network_policy import extract_client_ip as _extract_client_ip
from app.security import mask_secret, redact_sensitive_urls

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
    """Extract real client IP delegating to app.network_policy.extract_client_ip."""
    return _extract_client_ip(request)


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
        return redact_sensitive_urls(obj)[:500]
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
                    redact_sensitive_urls(error_message or "")[:500],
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
                    redact_sensitive_urls(error_message or "")[:400],
                    utc_now_iso(),
                ),
            )
    except Exception as exc:
        logger.warning("Failed to record bot_command_log: %s", exc)


def _parse_retention_days(raw_value: Any, default: int) -> int:
    try:
        days = int(raw_value)
    except (TypeError, ValueError):
        days = default
    if days <= 0:
        return 0
    return min(days, 3650)


def cleanup_old_logs(
    ops_days: int | None = None,
    security_days: int | None = None,
    *,
    actor: str = "scheduler",
    user_ctx: dict[str, Any] | None = None,
    request: Request | None = None,
) -> dict[str, int]:
    """Delete aged operational and security logs according to configured retention days."""
    effective_ops = _parse_retention_days(
        db.get_setting("log_retention_days_ops", "90") if ops_days is None else ops_days,
        90,
    )
    effective_security = _parse_retention_days(
        db.get_setting("log_retention_days_security", "365") if security_days is None else security_days,
        365,
    )

    now_utc = datetime.now(timezone.utc)
    delivery_deleted = 0
    sync_deleted = 0
    bot_cmd_deleted = 0
    auth_deleted = 0
    audit_deleted = 0

    with db.connection() as conn:
        if effective_ops > 0:
            ops_cutoff = (now_utc - timedelta(days=effective_ops)).replace(microsecond=0).isoformat()
            delivery_deleted = max(
                0,
                conn.execute("DELETE FROM delivery_logs WHERE sent_at < ?", (ops_cutoff,)).rowcount,
            )
            sync_deleted = max(
                0,
                conn.execute("DELETE FROM sync_logs WHERE created_at < ?", (ops_cutoff,)).rowcount,
            )
            bot_cmd_deleted = max(
                0,
                conn.execute("DELETE FROM bot_command_logs WHERE created_at < ?", (ops_cutoff,)).rowcount,
            )

        if effective_security > 0:
            sec_cutoff = (now_utc - timedelta(days=effective_security)).replace(microsecond=0).isoformat()
            auth_deleted = max(
                0,
                conn.execute("DELETE FROM auth_logs WHERE created_at < ?", (sec_cutoff,)).rowcount,
            )
            audit_deleted = max(
                0,
                conn.execute("DELETE FROM audit_logs WHERE created_at < ?", (sec_cutoff,)).rowcount,
            )

    total_deleted = delivery_deleted + sync_deleted + bot_cmd_deleted + auth_deleted + audit_deleted
    result = {
        "delivery_logs": delivery_deleted,
        "sync_logs": sync_deleted,
        "bot_command_logs": bot_cmd_deleted,
        "auth_logs": auth_deleted,
        "audit_logs": audit_deleted,
        "total_deleted": total_deleted,
    }

    if total_deleted > 0 or user_ctx is not None:
        record_audit_log(
            action="logs.retention_cleanup",
            resource_type="logs",
            resource_name="자동 보존 주기 정리",
            actor=None if user_ctx is not None else actor,
            user_ctx=user_ctx,
            request=request,
            details=result,
        )

    return result
