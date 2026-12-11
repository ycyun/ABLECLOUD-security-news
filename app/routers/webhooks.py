from __future__ import annotations

import hmac
import time
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status

from app.database import db
from app.services.activity_logger import record_bot_command_log
from app.services.command_handler import KNOWN_BOT_COMMANDS, extract_bot_command_name, handle_bot_command

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])


def _get_registered_synology_channels() -> list[tuple[str, str]]:
    """Return list of (channel_name, outgoing_token) for enabled Synology Chat channels."""
    items: list[tuple[str, str]] = []
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT name, config_json FROM channels WHERE platform = 'synology' AND enabled = 1"
        ).fetchall()
    for row in rows:
        cfg = db.parse_json_field(row["config_json"], {})
        tok = (cfg.get("outgoing_token") or "").strip()
        if tok:
            items.append((row["name"] or "synology", tok))
    return items


@router.post("/synology")
async def synology_outgoing_webhook(request: Request) -> dict[str, Any]:
    """Receive Synology Chat Outgoing Webhook (form-urlencoded or JSON) and reply with JSON `{"text": "..."}`.

    Synology Chat reserves `/` for built-in slash commands, so `!` commands
    (`!latest`, `!urgent`, `!search`, `!cve`, `!asset`, `!status`, `!help`) are recommended.
    """
    started = time.perf_counter()
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        data = await request.json()
    else:
        form = await request.form()
        data = dict(form)

    raw_text = str(data.get("text") or "").strip()
    trigger_word = str(data.get("trigger_word") or "").strip()
    sender = str(data.get("user_name") or data.get("username") or data.get("user_id") or "").strip()
    incoming_channel = str(data.get("channel_name") or data.get("channel_id") or "").strip()
    incoming_token = str(data.get("token") or "").strip()

    registered = _get_registered_synology_channels()
    if not registered:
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

    matched_channel_name = ""
    for ch_name, expected_tok in registered:
        if hmac.compare_digest(incoming_token, expected_tok):
            matched_channel_name = ch_name
            break

    if not matched_channel_name:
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
            error_message=str(exc)[:400],
        )
        raise
