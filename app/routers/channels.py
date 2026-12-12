from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.database import db, utc_now_iso
from app.network_policy import validate_outbound_url
from app.security import decrypt_secret_safe, encrypt_secret, is_masked_placeholder, mask_secret, require_auth
from app.services.activity_logger import record_audit_log
from app.services.delivery_policy import (
    DELIVERY_OVERRIDE_KEYS,
    extract_channel_delivery_override,
    get_platform_delivery_defaults,
    normalize_optional_override_value,
    resolve_channel_delivery_policy,
)
from app.services.dispatcher import get_all_channels, get_channel_by_id, send_test_notification
from app.services.notifiers.discord_bot import discord_bot_manager
from app.services.notifiers.telegram import telegram_poller

router = APIRouter(prefix="/api", tags=["channels"], dependencies=[Depends(require_auth)])

SECRET_CONFIG_KEYS = {"bot_token", "webhook_url", "outgoing_token"}


class ChannelPayload(BaseModel):
    platform: str = Field(..., pattern="^(telegram|discord|synology)$")
    name: str = Field(..., min_length=1, max_length=100)
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    include_keywords: str = ""
    exclude_keywords: str = ""
    feed_ids: list[int] = Field(default_factory=list)
    asset_tags: list[str] = Field(default_factory=list)
    notify_urgent_only: bool = False
    notify_asset_only: bool = False


class ChannelDeliveryPolicyPayload(BaseModel):
    send_interval_sec: float | None = None
    retry_delay_sec: float | None = None
    max_retries: int | None = None


def _sanitize_channel_for_ui(
    ch: dict[str, Any],
    platform_defaults: dict[str, dict[str, float | int]] | None = None,
) -> dict[str, Any]:
    cfg = dict(ch.get("config") or {})
    masked_cfg: dict[str, Any] = {}
    for k, v in cfg.items():
        if k in SECRET_CONFIG_KEYS and isinstance(v, str) and v.strip():
            plain = decrypt_secret_safe(v)
            if plain.strip():
                masked_cfg[k] = mask_secret(plain)
                masked_cfg[f"{k}_set"] = True
            else:
                masked_cfg[k] = ""
        else:
            masked_cfg[k] = v
    return {
        "id": ch["id"],
        "platform": ch["platform"],
        "name": ch["name"],
        "enabled": ch["enabled"],
        "config": masked_cfg,
        "delivery_policy": extract_channel_delivery_override(cfg),
        "effective_delivery_policy": resolve_channel_delivery_policy(ch, platform_defaults=platform_defaults),
        "include_keywords": ch.get("include_keywords", ""),
        "exclude_keywords": ch.get("exclude_keywords", ""),
        "feed_ids": ch.get("feed_ids", []),
        "asset_tags": ch.get("asset_tags", []),
        "notify_urgent_only": ch.get("notify_urgent_only", False),
        "notify_asset_only": ch.get("notify_asset_only", False),
        "updated_at": ch.get("updated_at", ""),
    }


def _merge_config(existing_cfg: dict[str, Any], incoming_cfg: dict[str, Any], platform: str) -> dict[str, Any]:
    merged = dict(existing_cfg)
    for k, v in incoming_cfg.items():
        if k.endswith("_set"):
            continue
        if k in DELIVERY_OVERRIDE_KEYS:
            normalized = normalize_optional_override_value(k, v)
            if normalized is None:
                merged.pop(k, None)
            else:
                merged[k] = normalized
            continue
        if k in SECRET_CONFIG_KEYS:
            if isinstance(v, str) and (not v.strip() or is_masked_placeholder(v)):
                # Keep existing secret if left empty or masked
                continue
            if k == "webhook_url" and isinstance(v, str) and v.strip():
                v = validate_outbound_url(v)
        merged[k] = v
    if platform == "synology" and "verify_ssl" not in merged:
        merged["verify_ssl"] = False
    if platform == "telegram" and "enable_polling" not in merged:
        merged["enable_polling"] = True
    return merged


def _encrypt_channel_config_secrets(cfg: dict[str, Any]) -> dict[str, Any]:
    encrypted = dict(cfg)
    for key in SECRET_CONFIG_KEYS:
        val = encrypted.get(key)
        if isinstance(val, str) and val.strip():
            encrypted[key] = encrypt_secret(val)
    return encrypted


async def _reload_workers() -> None:
    await telegram_poller.reload()
    await discord_bot_manager.reload()


@router.get("/channels")
def list_channels() -> list[dict[str, Any]]:
    platform_defaults = get_platform_delivery_defaults()
    return [
        _sanitize_channel_for_ui(c, platform_defaults=platform_defaults)
        for c in get_all_channels(enabled_only=False)
    ]


@router.post("/channels", status_code=status.HTTP_201_CREATED)
async def create_channel(
    body: ChannelPayload,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    try:
        cfg = _merge_config({}, body.config, body.platform)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utc_now_iso()
    with db.connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO channels (
                platform, name, enabled, config_json, include_keywords, exclude_keywords,
                feed_ids_json, asset_tags_json, notify_urgent_only, notify_asset_only,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                body.platform,
                body.name.strip(),
                1 if body.enabled else 0,
                json.dumps(_encrypt_channel_config_secrets(cfg), ensure_ascii=False),
                body.include_keywords.strip(),
                body.exclude_keywords.strip(),
                json.dumps(body.feed_ids),
                json.dumps(body.asset_tags, ensure_ascii=False),
                1 if body.notify_urgent_only else 0,
                1 if body.notify_asset_only else 0,
                now,
                now,
            ),
        )
        new_id = cur.lastrowid

    await _reload_workers()
    ch = get_channel_by_id(new_id)
    assert ch is not None
    record_audit_log(
        action="channel.create",
        resource_type="channel",
        resource_id=new_id,
        resource_name=ch["name"],
        user_ctx=user_ctx,
        request=request,
        details={"platform": ch["platform"], "enabled": ch["enabled"]},
    )
    return _sanitize_channel_for_ui(ch)


@router.put("/channels/{channel_id}")
async def update_channel(
    channel_id: int,
    body: ChannelPayload,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    existing = get_channel_by_id(channel_id)
    if not existing:
        raise HTTPException(status_code=404, detail="채널을 찾을 수 없습니다.")

    try:
        cfg = _merge_config(existing["config"], body.config, body.platform)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utc_now_iso()
    with db.connection() as conn:
        conn.execute(
            """
            UPDATE channels
            SET platform = ?, name = ?, enabled = ?, config_json = ?,
                include_keywords = ?, exclude_keywords = ?,
                feed_ids_json = ?, asset_tags_json = ?,
                notify_urgent_only = ?, notify_asset_only = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                body.platform,
                body.name.strip(),
                1 if body.enabled else 0,
                json.dumps(_encrypt_channel_config_secrets(cfg), ensure_ascii=False),
                body.include_keywords.strip(),
                body.exclude_keywords.strip(),
                json.dumps(body.feed_ids),
                json.dumps(body.asset_tags, ensure_ascii=False),
                1 if body.notify_urgent_only else 0,
                1 if body.notify_asset_only else 0,
                now,
                channel_id,
            ),
        )

    await _reload_workers()
    updated = get_channel_by_id(channel_id)
    assert updated is not None
    record_audit_log(
        action="channel.update",
        resource_type="channel",
        resource_id=channel_id,
        resource_name=updated["name"],
        user_ctx=user_ctx,
        request=request,
        details={"platform": updated["platform"], "enabled": updated["enabled"]},
    )
    return _sanitize_channel_for_ui(updated)


@router.patch("/channels/{channel_id}/delivery-policy")
def update_channel_delivery_policy(
    channel_id: int,
    body: ChannelDeliveryPolicyPayload,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    existing = get_channel_by_id(channel_id)
    if not existing:
        raise HTTPException(status_code=404, detail="채널을 찾을 수 없습니다.")

    patch = {
        "send_interval_sec": body.send_interval_sec,
        "retry_delay_sec": body.retry_delay_sec,
        "max_retries": body.max_retries,
    }
    try:
        cfg = _merge_config(existing["config"], patch, existing["platform"])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utc_now_iso()
    with db.connection() as conn:
        conn.execute(
            "UPDATE channels SET config_json = ?, updated_at = ? WHERE id = ?",
            (json.dumps(_encrypt_channel_config_secrets(cfg), ensure_ascii=False), now, channel_id),
        )

    updated = get_channel_by_id(channel_id)
    assert updated is not None
    record_audit_log(
        action="channel.delivery_policy",
        resource_type="channel",
        resource_id=channel_id,
        resource_name=updated["name"],
        user_ctx=user_ctx,
        request=request,
        details={"platform": updated["platform"], "override": extract_channel_delivery_override(cfg)},
    )
    return _sanitize_channel_for_ui(updated)


@router.delete("/channels/{channel_id}")
async def delete_channel(
    channel_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    existing = get_channel_by_id(channel_id)
    with db.connection() as conn:
        cur = conn.execute("DELETE FROM channels WHERE id = ?", (channel_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="채널을 찾을 수 없습니다.")
    await _reload_workers()
    record_audit_log(
        action="channel.delete",
        resource_type="channel",
        resource_id=channel_id,
        resource_name=existing["name"] if existing else f"channel#{channel_id}",
        user_ctx=user_ctx,
        request=request,
        details={"platform": existing["platform"] if existing else ""},
    )
    return {"ok": True}


@router.post("/channels/{channel_id}/test")
async def test_channel(
    channel_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    existing = get_channel_by_id(channel_id)
    try:
        res = await send_test_notification(channel_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit_log(
        action="channel.test",
        resource_type="channel",
        resource_id=channel_id,
        resource_name=existing["name"] if existing else f"channel#{channel_id}",
        user_ctx=user_ctx,
        request=request,
        status="success" if res.get("status") == "sent" else "failed",
        details={"platform": existing["platform"] if existing else "", "error": res.get("error", "")},
    )
    return res
