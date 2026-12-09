from __future__ import annotations

import hmac
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status

from app.database import db
from app.services.command_handler import KNOWN_BOT_COMMANDS, handle_bot_command

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])


def _get_registered_synology_tokens() -> list[str]:
    tokens: list[str] = []
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT config_json FROM channels WHERE platform = 'synology' AND enabled = 1"
        ).fetchall()
    for row in rows:
        cfg = db.parse_json_field(row["config_json"], {})
        tok = (cfg.get("outgoing_token") or "").strip()
        if tok:
            tokens.append(tok)
    return tokens


@router.post("/synology")
async def synology_outgoing_webhook(request: Request) -> dict[str, Any]:
    """Receive Synology Chat Outgoing Webhook (form-urlencoded or JSON) and reply with JSON `{"text": "..."}`."""
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        data = await request.json()
    else:
        form = await request.form()
        data = dict(form)

    incoming_token = str(data.get("token") or "").strip()
    expected_tokens = _get_registered_synology_tokens()
    if not expected_tokens:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="활성화된 Synology Chat Outgoing Webhook 토큰이 설정되어 있지 않습니다.",
        )

    if not any(hmac.compare_digest(incoming_token, t) for t in expected_tokens):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="유효하지 않은 Synology Webhook 토큰입니다.")

    text = str(data.get("text") or "").strip()
    trigger_word = str(data.get("trigger_word") or "").strip()

    # Only strip trigger_word when it is a custom prefix (e.g. "!보안"),
    # NOT when the trigger word itself is a built-in command (e.g. "/asset", "/cve", "/search") or "/"
    trigger_cmd = trigger_word.lower().lstrip("/!")
    if (
        trigger_word
        and trigger_cmd
        and trigger_cmd not in KNOWN_BOT_COMMANDS
        and text.lower().startswith(trigger_word.lower())
    ):
        remainder = text[len(trigger_word) :].strip()
        if remainder:
            text = remainder

    reply_text = await handle_bot_command(text, fmt="synology")
    return {"text": reply_text}
