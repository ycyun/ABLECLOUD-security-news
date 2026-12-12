from __future__ import annotations

import sqlite3
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile
from pydantic import BaseModel

from app.config import settings
from app.database import db
from app.network_policy import normalize_cidr_setting, validate_outbound_url
from app.security import (
    decrypt_secret_safe,
    encrypt_secret,
    is_masked_placeholder,
    mask_secret,
    read_upload_with_limit,
    require_auth,
    validate_http_url,
)
from app.services.activity_logger import record_audit_log
from app.services.asset_matcher import rescan_all_articles
from app.services.cve_service import invalidate_detected_cves_cache
from app.services.delivery_policy import get_platform_delivery_defaults, save_platform_delivery_defaults
from app.services.summarizer import list_ollama_models

router = APIRouter(prefix="/api/settings", tags=["settings"], dependencies=[Depends(require_auth)])

REQUIRED_DB_TABLES = {"feeds", "articles", "asset_profiles", "app_settings"}


class SettingsUpdate(BaseModel):
    poll_interval_minutes: int | None = None
    urgent_keywords: str | None = None
    urgent_require_asset_match: bool | None = None
    auth_enabled: bool | None = None
    ollama_enabled: bool | None = None
    ollama_base_url: str | None = None
    ollama_model: str | None = None
    ollama_auto_mode: str | None = None
    ollama_prompt: str | None = None
    nvd_api_key: str | None = None
    outbound_blocked_cidrs: str | None = None
    outbound_allowed_cidrs: str | None = None
    inbound_blocked_cidrs: str | None = None
    trusted_proxy_cidrs: str | None = None
    bot_whitelist_enabled: bool | None = None
    skip_initial_sync_notifications: bool | None = None
    auto_cve_enrich: bool | None = None
    auto_cve_max_per_article: int | None = None
    public_base_url: str | None = None
    log_retention_days_ops: int | None = None
    log_retention_days_security: int | None = None
    channel_delivery_defaults: dict[str, dict[str, Any]] | None = None


@router.get("")
def get_settings() -> dict[str, Any]:
    raw = db.get_all_settings()
    nvd_key_plain = decrypt_secret_safe(raw.get("nvd_api_key", ""))
    return {
        "poll_interval_minutes": int(raw.get("poll_interval_minutes", "15")),
        "urgent_keywords": raw.get("urgent_keywords", ""),
        "urgent_require_asset_match": raw.get("urgent_require_asset_match", "true").lower() == "true",
        "auth_enabled": raw.get("auth_enabled", "true").lower() == "true",
        "ollama_enabled": raw.get("ollama_enabled", "false").lower() == "true",
        "ollama_base_url": raw.get("ollama_base_url", "http://localhost:11434"),
        "ollama_model": raw.get("ollama_model", "llama3.2"),
        "ollama_auto_mode": raw.get("ollama_auto_mode", "urgent"),
        "ollama_prompt": raw.get("ollama_prompt", ""),
        "nvd_api_key": mask_secret(nvd_key_plain) if nvd_key_plain else "",
        "nvd_api_key_set": bool(nvd_key_plain),
        "outbound_blocked_cidrs": raw.get("outbound_blocked_cidrs", settings.outbound_blocked_cidrs),
        "outbound_allowed_cidrs": raw.get("outbound_allowed_cidrs", settings.outbound_allowed_cidrs),
        "inbound_blocked_cidrs": raw.get("inbound_blocked_cidrs", settings.inbound_blocked_cidrs),
        "trusted_proxy_cidrs": raw.get("trusted_proxy_cidrs", settings.trusted_proxy_cidrs),
        "bot_whitelist_enabled": raw.get("bot_whitelist_enabled", "true").lower() == "true",
        "skip_initial_sync_notifications": raw.get("skip_initial_sync_notifications", "true").lower() == "true",
        "auto_cve_enrich": raw.get("auto_cve_enrich", "true").lower() == "true",
        "auto_cve_max_per_article": int(raw.get("auto_cve_max_per_article", "5")),
        "public_base_url": raw.get("public_base_url", settings.public_base_url),
        "log_retention_days_ops": int(raw.get("log_retention_days_ops", "90") or "90"),
        "log_retention_days_security": int(raw.get("log_retention_days_security", "365") or "365"),
        "channel_delivery_defaults": get_platform_delivery_defaults(),
    }


@router.put("")
def update_settings(
    body: SettingsUpdate,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    current_raw = db.get_all_settings()
    updates: dict[str, str] = {}

    for cidr_field in (
        "outbound_blocked_cidrs",
        "outbound_allowed_cidrs",
        "inbound_blocked_cidrs",
        "trusted_proxy_cidrs",
    ):
        raw_val = getattr(body, cidr_field)
        if raw_val is not None:
            try:
                updates[cidr_field] = normalize_cidr_setting(raw_val)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

    if body.poll_interval_minutes is not None:
        interval = max(1, min(1440, int(body.poll_interval_minutes)))
        updates["poll_interval_minutes"] = str(interval)
    if body.urgent_keywords is not None:
        updates["urgent_keywords"] = body.urgent_keywords.strip()
    if body.urgent_require_asset_match is not None:
        updates["urgent_require_asset_match"] = "true" if body.urgent_require_asset_match else "false"
    if body.auth_enabled is not None:
        updates["auth_enabled"] = "true" if body.auth_enabled else "false"
    if body.bot_whitelist_enabled is not None:
        updates["bot_whitelist_enabled"] = "true" if body.bot_whitelist_enabled else "false"
    if body.ollama_enabled is not None:
        updates["ollama_enabled"] = "true" if body.ollama_enabled else "false"

    effective_outbound_blocked = updates.get(
        "outbound_blocked_cidrs",
        current_raw.get("outbound_blocked_cidrs", settings.outbound_blocked_cidrs),
    )
    effective_outbound_allowed = updates.get(
        "outbound_allowed_cidrs",
        current_raw.get("outbound_allowed_cidrs", settings.outbound_allowed_cidrs),
    )
    effective_ollama_enabled = (
        body.ollama_enabled
        if body.ollama_enabled is not None
        else (current_raw.get("ollama_enabled", "false").lower() == "true")
    )
    stored_ollama_url = (current_raw.get("ollama_base_url", "http://localhost:11434") or "").strip().rstrip("/")
    if body.ollama_base_url is not None:
        cleaned_ollama = body.ollama_base_url.strip().rstrip("/")
        try:
            validate_http_url(cleaned_ollama)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        effective_ollama_url = cleaned_ollama
        updates["ollama_base_url"] = cleaned_ollama
    else:
        effective_ollama_url = stored_ollama_url

    if effective_ollama_enabled or (body.ollama_base_url is not None and effective_ollama_url != stored_ollama_url):
        try:
            validate_outbound_url(
                effective_ollama_url,
                blocked_cidrs=effective_outbound_blocked,
                allowed_cidrs=effective_outbound_allowed,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if body.ollama_model is not None:
        updates["ollama_model"] = body.ollama_model.strip()
    if body.ollama_auto_mode is not None and body.ollama_auto_mode in {"off", "urgent", "all"}:
        updates["ollama_auto_mode"] = body.ollama_auto_mode
    if body.ollama_prompt is not None:
        updates["ollama_prompt"] = body.ollama_prompt.strip()
    if body.skip_initial_sync_notifications is not None:
        updates["skip_initial_sync_notifications"] = "true" if body.skip_initial_sync_notifications else "false"
    if body.auto_cve_enrich is not None:
        updates["auto_cve_enrich"] = "true" if body.auto_cve_enrich else "false"
    if body.auto_cve_max_per_article is not None:
        updates["auto_cve_max_per_article"] = str(max(1, min(20, int(body.auto_cve_max_per_article))))
    if body.public_base_url is not None:
        cleaned_base = body.public_base_url.strip().rstrip("/")
        if cleaned_base:
            try:
                updates["public_base_url"] = validate_http_url(cleaned_base).rstrip("/")
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            updates["public_base_url"] = ""
    for retention_key in ("log_retention_days_ops", "log_retention_days_security"):
        retention_val = getattr(body, retention_key)
        if retention_val is not None:
            days = int(retention_val)
            if days < 0:
                raise HTTPException(status_code=400, detail="로그 보존 기간은 0(영구 보존) 또는 7~3650일이어야 합니다.")
            if days == 0:
                updates[retention_key] = "0"
            else:
                updates[retention_key] = str(max(7, min(3650, days)))
    if body.nvd_api_key is not None and not is_masked_placeholder(body.nvd_api_key):
        cleaned_key = body.nvd_api_key.strip()
        updates["nvd_api_key"] = encrypt_secret(cleaned_key) if cleaned_key else ""

    changed_delivery_defaults = False
    if body.channel_delivery_defaults is not None:
        try:
            save_platform_delivery_defaults(body.channel_delivery_defaults)
            changed_delivery_defaults = True
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    old_urgent_kw = current_raw.get("urgent_keywords", "")
    old_req_asset = current_raw.get("urgent_require_asset_match", "true").lower()
    urgency_policy_changed = (
        ("urgent_keywords" in updates and updates["urgent_keywords"] != old_urgent_kw)
        or ("urgent_require_asset_match" in updates and updates["urgent_require_asset_match"] != old_req_asset)
    )

    if updates:
        db.set_settings(updates)

    if urgency_policy_changed:
        rescan_all_articles()
        invalidate_detected_cves_cache()

    if "poll_interval_minutes" in updates:
        from app.main import reschedule_poll_job

        reschedule_poll_job(int(updates["poll_interval_minutes"]))

    changed_keys = list(updates.keys())
    if changed_delivery_defaults:
        changed_keys.append("channel_delivery_defaults")
    if changed_keys:
        audit_details: dict[str, Any] = {"changed_keys": changed_keys}
        if "auth_enabled" in updates:
            audit_details["auth_enabled"] = updates["auth_enabled"]
        if "poll_interval_minutes" in updates:
            audit_details["poll_interval_minutes"] = updates["poll_interval_minutes"]
        if "urgent_require_asset_match" in updates:
            audit_details["urgent_require_asset_match"] = updates["urgent_require_asset_match"]
        if changed_delivery_defaults:
            audit_details["channel_delivery_defaults"] = body.channel_delivery_defaults
        record_audit_log(
            action="settings.update",
            resource_type="settings",
            resource_name="시스템 설정",
            user_ctx=user_ctx,
            request=request,
            details=audit_details,
        )

    return get_settings()


@router.get("/ollama/models")
async def get_ollama_models(base_url: str | None = Query(default=None)) -> dict[str, Any]:
    return await list_ollama_models(base_url=base_url)


@router.get("/db/export")
def export_database(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> Response:
    """Create a WAL-consistent SQLite backup snapshot and return it as a downloadable .db file."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        with db.connection() as src_conn:
            dst_conn = sqlite3.connect(str(tmp_path))
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
        content = tmp_path.read_bytes()
    finally:
        tmp_path.unlink(missing_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"vulnwatch_backup_{stamp}.db"
    record_audit_log(
        action="database.export",
        resource_type="database",
        resource_name=filename,
        user_ctx=user_ctx,
        request=request,
        details={"size_bytes": len(content)},
    )
    return Response(
        content=content,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/db/import")
async def import_database(
    request: Request,
    file: UploadFile = File(...),
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    """Validate and atomically restore an uploaded SQLite .db backup into the live database."""
    raw = await read_upload_with_limit(file, 200 * 1024 * 1024)
    if not raw or len(raw) < 100:
        raise HTTPException(status_code=400, detail="유효한 SQLite DB 파일을 업로드해 주세요 (최대 200MB).")
    if not raw.startswith(b"SQLite format 3\x00"):
        raise HTTPException(status_code=400, detail="올바른 SQLite 3 데이터베이스 파일이 아닙니다.")

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp.write(raw)
        tmp_path = Path(tmp.name)

    try:
        # 1. Validate SQLite integrity & required VulnWatch schema
        try:
            check_conn = sqlite3.connect(str(tmp_path))
            try:
                integrity = check_conn.execute("PRAGMA integrity_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    raise HTTPException(status_code=400, detail="손상된 SQLite 데이터베이스 파일입니다.")
                tables = {
                    r[0]
                    for r in check_conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                missing = REQUIRED_DB_TABLES - tables
                if missing:
                    raise HTTPException(
                        status_code=400,
                        detail=f"VulnWatch DB 형식이 아닙니다 (누락 테이블: {', '.join(sorted(missing))}).",
                    )
            finally:
                check_conn.close()
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"DB 파일 검증 실패: {exc}") from exc

        # 2. Save automatic safety backup of current live DB, then restore atomically via sqlite3.backup
        safety_bak = db.db_path.with_suffix(".db.bak")
        with db.connection() as live_conn:
            bak_conn = sqlite3.connect(str(safety_bak))
            try:
                live_conn.backup(bak_conn)
            finally:
                bak_conn.close()

            src_conn = sqlite3.connect(str(tmp_path))
            try:
                src_conn.backup(live_conn)
            finally:
                src_conn.close()

        # Ensure any newer tables/settings exist after restoring an older backup
        db.init_db()
        db.bump_all_users_token_version()
        invalidate_detected_cves_cache()

        # Reload scheduler interval and messenger workers cleanly
        from app.main import reschedule_poll_job
        from app.services.notifiers.discord_bot import discord_bot_manager
        from app.services.notifiers.telegram import telegram_poller

        interval = int(db.get_setting("poll_interval_minutes", "15") or "15")
        reschedule_poll_job(interval)
        await telegram_poller.reload()
        await discord_bot_manager.reload()

        with db.connection() as conn:
            summary = {
                "feeds": conn.execute("SELECT COUNT(*) FROM feeds").fetchone()[0],
                "articles": conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0],
                "asset_profiles": conn.execute("SELECT COUNT(*) FROM asset_profiles").fetchone()[0],
                "channels": conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0],
                "cve_cache": conn.execute("SELECT COUNT(*) FROM cve_cache").fetchone()[0],
            }
        record_audit_log(
            action="database.import",
            resource_type="database",
            resource_name=file.filename or "backup.db",
            user_ctx=user_ctx,
            request=request,
            details={"restored_bytes": len(raw), "summary": summary},
        )
        return {"ok": True, "restored_bytes": len(raw), "summary": summary}
    finally:
        tmp_path.unlink(missing_ok=True)
