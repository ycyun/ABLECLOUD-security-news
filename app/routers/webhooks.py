from __future__ import annotations

import hmac
import time
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status

from app.database import db
from app.security import SlidingWindowRateLimiter, decrypt_secret_safe, redact_sensitive_urls
from app.services.activity_logger import extract_client_ip, record_bot_command_log
from app.services.bot_access import check_or_register_bot_user
from app.services.command_handler import KNOWN_BOT_COMMANDS, extract_bot_command_name, handle_bot_command

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])

WEBHOOK_RATE_LIMIT_MAX = 20
WEBHOOK_RATE_LIMIT_WINDOW_SEC = 60.0
_WEBHOOK_RATE_LIMITER = SlidingWindowRateLimiter()


def reset_webhook_rate_limit(key: str | None = None) -> None:
    """Reset in-memory webhook rate-limit buckets (primarily for tests)."""
    _WEBHOOK_RATE_LIMITER.reset(key)


def _get_registered_synology_channels() -> list[tuple[int, str, str]]:
    """Return list of (channel_id, channel_name, outgoing_token) for enabled Synology Chat channels."""
    items: list[tuple[int, str, str]] = []
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT id, name, config_json FROM channels WHERE platform = 'synology' AND enabled = 1"
        ).fetchall()
    for row in rows:
        cfg = db.parse_json_field(row["config_json"], {})
        tok = decrypt_secret_safe(cfg.get("outgoing_token")).strip()
        if tok:
            items.append((int(row["id"]), row["name"] or "synology", tok))
    return items


@router.post("/synology")
async def synology_outgoing_webhook(request: Request) -> dict[str, Any]:
    """Receive Synology Chat Outgoing Webhook (form-urlencoded or JSON) and reply with JSON `{"text": "..."}`.

    Synology Chat reserves `/` for built-in slash commands, so `!` commands
    (`!latest`, `!urgent`, `!search`, `!cve`, `!asset`, `!status`, `!help`) are recommended.
    """
    started = time.perf_counter()
    client_ip = extract_client_ip(request) or "unknown"
    limited, retry_after = _WEBHOOK_RATE_LIMITER.is_limited(
        client_ip, WEBHOOK_RATE_LIMIT_MAX, WEBHOOK_RATE_LIMIT_WINDOW_SEC
    )
    if limited:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="요청이 너무 많습니다. 잠시 후 다시 시도하세요.",
            headers={"Retry-After": str(retry_after)},
        )

    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            data = await request.json()
        except Exception as exc:
            _WEBHOOK_RATE_LIMITER.record_attempt(client_ip, WEBHOOK_RATE_LIMIT_WINDOW_SEC)
            raise HTTPException(status_code=400, detail="유효하지 않은 JSON 요청 본문입니다.") from exc
        if not isinstance(data, dict):
            _WEBHOOK_RATE_LIMITER.record_attempt(client_ip, WEBHOOK_RATE_LIMIT_WINDOW_SEC)
            raise HTTPException(status_code=400, detail="유효하지 않은 JSON 요청 본문입니다.")
    else:
        try:
            form = await request.form()
            data = dict(form)
        except Exception as exc:
            _WEBHOOK_RATE_LIMITER.record_attempt(client_ip, WEBHOOK_RATE_LIMIT_WINDOW_SEC)
            raise HTTPException(status_code=400, detail="유효하지 않은 요청 본문입니다.") from exc

    raw_text = str(data.get("text") or "").strip()
    trigger_word = str(data.get("trigger_word") or "").strip()
    uid = str(data.get("user_id") or "").strip()
    username = str(data.get("user_name") or data.get("username") or "").strip()
    display_name = str(data.get("display_name") or username).strip()
    sender = username or uid
    incoming_channel = str(data.get("channel_name") or data.get("channel_id") or "").strip()
    incoming_token = str(data.get("token") or "").strip()

    registered = _get_registered_synology_channels()
    if not registered:
        _WEBHOOK_RATE_LIMITER.record_attempt(client_ip, WEBHOOK_RATE_LIMIT_WINDOW_SEC)
        record_bot_command_log(
            platform="synology",
            channel_ref=incoming_channel,
            sender=sender,
            command=extract_bot_command_name(raw_text),
            raw_text=raw_text,
            status="rejected",
            request=request,
            duration_ms=int((time.perf_counter() - started) * 1000),
            error_message="활성화된 Synology Chat Outgoing Webhook 토큰 미설정",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="활성화된 Synology Chat Outgoing Webhook 토큰이 설정되어 있지 않습니다.",
        )

    matched_channel_id = 0
    matched_channel_name = ""
    incoming_token_bytes = incoming_token.encode("utf-8")
    for ch_id, ch_name, expected_tok in registered:
        if hmac.compare_digest(incoming_token_bytes, expected_tok.encode("utf-8")):
            matched_channel_id = ch_id
            matched_channel_name = ch_name
            break

    if not matched_channel_name:
        _WEBHOOK_RATE_LIMITER.record_attempt(client_ip, WEBHOOK_RATE_LIMIT_WINDOW_SEC)
        record_bot_command_log(
            platform="synology",
            channel_ref=incoming_channel,
            sender=sender,
            command=extract_bot_command_name(raw_text),
            raw_text=raw_text,
            status="rejected",
            request=request,
            duration_ms=int((time.perf_counter() - started) * 1000),
            error_message="유효하지 않은 Synology Webhook 토큰",
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="유효하지 않은 Synology Webhook 토큰입니다.")

    text = raw_text
    # Normalize "! latest" when trigger_word is just "!"
    if trigger_word in {"!", "/"} and text.startswith(trigger_word):
        rest = text[len(trigger_word) :]
        if rest and rest[0].isspace():
            text = f"{trigger_word}{rest.lstrip()}"

    # Only strip trigger_word when it is a custom prefix (e.g. "!보안"),
    # NOT when the trigger word itself is a built-in command (e.g. "!asset", "!cve", "!search") or "!"
    trigger_cmd = trigger_word.lower().lstrip("/!")
    if (
        trigger_word
        and trigger_cmd
        and trigger_cmd not in KNOWN_BOT_COMMANDS
        and text.lower().startswith(trigger_word.lower())
    ):
        remainder = text[len(trigger_word) :].strip()
        text = remainder if remainder else "!help"

    cmd_name = extract_bot_command_name(text)
    channel_ref = incoming_channel or matched_channel_name

    allowed, access_status, notice = check_or_register_bot_user(
        "synology",
        uid,
        username=username,
        display_name=display_name,
        channel_ref=channel_ref,
        command=cmd_name,
        channel_id=matched_channel_id,
    )
    if not allowed:
        record_bot_command_log(
            platform="synology",
            channel_ref=channel_ref,
            sender=sender,
            command=cmd_name,
            raw_text=raw_text,
            status="rejected",
            request=request,
            duration_ms=int((time.perf_counter() - started) * 1000),
            error_message=f"bot_access:{access_status}",
        )
        if access_status == "blocked":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="차단된 봇 사용자입니다.")
        if access_status == "pending":
            return {"text": notice} if notice else {}
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="허용되지 않은 봇 사용자입니다.")

    try:
        reply_text = await handle_bot_command(text, fmt="synology")
        record_bot_command_log(
            platform="synology",
            channel_ref=channel_ref,
            sender=sender,
            command=cmd_name,
            raw_text=raw_text,
            status="ok",
            response_preview=reply_text[:300],
            request=request,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
        return {"text": reply_text}
    except Exception as exc:
        record_bot_command_log(
            platform="synology",
            channel_ref=channel_ref,
            sender=sender,
            command=cmd_name,
            raw_text=raw_text,
            status="error",
            request=request,
            duration_ms=int((time.perf_counter() - started) * 1000),
            error_message=redact_sensitive_urls(str(exc))[:400],
        )
        raise
