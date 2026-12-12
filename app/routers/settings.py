from __future__ import annotations

import base64
import binascii
import sqlite3
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile
from pydantic import BaseModel, Field

from app.config import settings
from app.database import DEFAULT_BRAND_ICON, DEFAULT_BRAND_NAME, DEFAULT_OLLAMA_PROMPT, db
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
from app.services.message_templates import (
    ARTICLE_TEMPLATE_VARIABLES,
    CVE_TEMPLATE_VARIABLES,
    DEFAULT_ARTICLE_TEMPLATE,
    DEFAULT_CVE_TEMPLATE,
    get_global_message_templates,
    save_global_message_templates,
)
from app.services.notifiers.discord_bot import build_discord_article_payload, build_discord_cve_payload
from app.services.notifiers.synology import build_synology_article_text, build_synology_cve_text
from app.services.notifiers.telegram import build_telegram_article_html, build_telegram_cve_html
from app.services.summarizer import list_ollama_models, reset_ai_profile_cooldowns, resolve_provider_base_url

router = APIRouter(prefix="/api/settings", tags=["settings"], dependencies=[Depends(require_auth)])

REQUIRED_DB_TABLES = {"feeds", "articles", "asset_profiles", "app_settings"}
MAX_BRAND_ICON_DATA_BYTES = 128 * 1024  # 128 KB
_ALLOWED_IMAGE_PREFIXES: tuple[tuple[str, str, bytes], ...] = (
    ("data:image/png;base64,", "data:image/png;base64,", b"\x89PNG\r\n\x1a\n"),
    ("data:image/jpeg;base64,", "data:image/jpeg;base64,", b"\xff\xd8\xff"),
    ("data:image/jpg;base64,", "data:image/jpeg;base64,", b"\xff\xd8\xff"),
    ("data:image/gif;base64,", "data:image/gif;base64,", b"GIF8"),
    ("data:image/webp;base64,", "data:image/webp;base64,", b"RIFF"),
)


def _validate_brand_icon(raw_icon: str) -> str:
    cleaned = (raw_icon or "").strip()
    if not cleaned:
        return DEFAULT_BRAND_ICON
    low = cleaned.lower()
    if low.startswith("data:"):
        for match_prefix, canonical_prefix, magic in _ALLOWED_IMAGE_PREFIXES:
            if low.startswith(match_prefix):
                b64_part = cleaned[len(match_prefix) :].strip()
                try:
                    decoded = base64.b64decode(b64_part, validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise ValueError("올바른 Base64 이미지 데이터가 아닙니다.") from exc
                if not decoded or len(decoded) > MAX_BRAND_ICON_DATA_BYTES:
                    raise ValueError("로고 이미지는 128KB 이하의 파일만 업로드할 수 있습니다.")
                if not decoded.startswith(magic):
                    raise ValueError("이미지 파일 시그니처가 올바르지 않습니다.")
                if canonical_prefix.startswith("data:image/webp") and decoded[8:12] != b"WEBP":
                    raise ValueError("유효한 WebP 이미지가 아닙니다.")
                return f"{canonical_prefix}{base64.b64encode(decoded).decode('ascii')}"
        raise ValueError("로고 이미지는 PNG, JPEG, WebP, GIF 형식만 허용됩니다 (SVG 불가).")

    if any(ch in cleaned for ch in ("<", ">", '"', "'")) or "://" in low or low.startswith("javascript:"):
        raise ValueError("로고 아이콘 텍스트에는 HTML 태그나 URL을 사용할 수 없습니다.")
    if any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("로고 아이콘에 제어 문자를 사용할 수 없습니다.")
    if len(cleaned) > 16:
        raise ValueError("로고 이모지/아이콘 텍스트는 16자 이하여야 합니다.")
    return cleaned


class TemplatePreviewRequest(BaseModel):
    kind: str = Field(default="article", pattern="^(article|cve)$")
    template: str = Field(default="", max_length=4000)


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
    ai_summary_enabled: bool | None = None
    ai_auto_mode: str | None = None
    ai_prompt: str | None = None
    ai_extract_cve_products: bool | None = None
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
    brand_name: str | None = None
    brand_subtitle: str | None = None
    brand_login_subtitle: str | None = None
    brand_icon: str | None = None
    brand_bot_name: str | None = None
    bot_message_templates: dict[str, str | None] | None = None
    channel_delivery_defaults: dict[str, dict[str, Any]] | None = None


@router.get("")
def get_settings() -> dict[str, Any]:
    raw = db.get_all_settings()
    nvd_key_plain = decrypt_secret_safe(raw.get("nvd_api_key", ""))
    branding = db.get_branding()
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
        "ai_summary_enabled": raw.get("ai_summary_enabled", "true").lower() == "true",
        "ai_auto_mode": raw.get("ollama_auto_mode", "urgent"),
        "ai_prompt": raw.get("ollama_prompt", DEFAULT_OLLAMA_PROMPT),
        "default_ai_prompt": DEFAULT_OLLAMA_PROMPT,
        "ai_extract_cve_products": raw.get("ai_extract_cve_products", "true").lower() == "true",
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
        "brand_name": branding["brand_name"],
        "brand_subtitle": branding["brand_subtitle"],
        "brand_login_subtitle": branding["brand_login_subtitle"],
        "brand_icon": branding["brand_icon"],
        "brand_bot_name": branding["brand_bot_name"],
        "effective_bot_name": branding["effective_bot_name"],
        "bot_message_templates": get_global_message_templates(),
        "default_bot_message_templates": {
            "article": DEFAULT_ARTICLE_TEMPLATE,
            "cve": DEFAULT_CVE_TEMPLATE,
        },
        "template_variables": {
            "article": ARTICLE_TEMPLATE_VARIABLES,
            "cve": CVE_TEMPLATE_VARIABLES,
        },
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
    if body.ai_summary_enabled is not None:
        updates["ai_summary_enabled"] = "true" if body.ai_summary_enabled else "false"
    if body.ai_extract_cve_products is not None:
        updates["ai_extract_cve_products"] = "true" if body.ai_extract_cve_products else "false"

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

    effective_ai_summary_enabled = (
        body.ai_summary_enabled
        if body.ai_summary_enabled is not None
        else (current_raw.get("ai_summary_enabled", "true").lower() == "true")
    )
    if effective_ai_summary_enabled and (
        "outbound_blocked_cidrs" in updates
        or "outbound_allowed_cidrs" in updates
        or body.ai_summary_enabled is True
    ):
        with db.connection() as conn:
            enabled_ai_rows = conn.execute(
                "SELECT name, provider, base_url FROM ai_profiles WHERE enabled = 1 ORDER BY priority ASC, id ASC"
            ).fetchall()
        for prof_row in enabled_ai_rows:
            eff_prof_url = resolve_provider_base_url(prof_row["provider"], prof_row["base_url"])
            try:
                validate_outbound_url(
                    eff_prof_url,
                    blocked_cidrs=effective_outbound_blocked,
                    allowed_cidrs=effective_outbound_allowed,
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=400,
                    detail=f"활성 AI 프로필({prof_row['name']}) URL 정책 위반: {exc}",
                ) from exc

    if body.ollama_model is not None:
        updates["ollama_model"] = body.ollama_model.strip()
    if body.ollama_auto_mode is not None and body.ollama_auto_mode in {"off", "urgent", "all"}:
        updates["ollama_auto_mode"] = body.ollama_auto_mode
    if body.ai_auto_mode is not None and body.ai_auto_mode in {"off", "urgent", "all"}:
        updates["ollama_auto_mode"] = body.ai_auto_mode
    if body.ollama_prompt is not None:
        updates["ollama_prompt"] = body.ollama_prompt.strip()
    if body.ai_prompt is not None:
        updates["ollama_prompt"] = body.ai_prompt.strip()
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

    if body.brand_name is not None:
        cleaned_bname = body.brand_name.strip()
        if len(cleaned_bname) > 40:
            raise HTTPException(status_code=400, detail="서비스 이름(brand_name)은 40자 이하여야 합니다.")
        if any(ord(ch) < 32 for ch in cleaned_bname):
            raise HTTPException(status_code=400, detail="서비스 이름에 제어 문자를 사용할 수 없습니다.")
        updates["brand_name"] = cleaned_bname or DEFAULT_BRAND_NAME
    if body.brand_subtitle is not None:
        cleaned_bsub = body.brand_subtitle.strip()
        if len(cleaned_bsub) > 60:
            raise HTTPException(status_code=400, detail="사이드바 보조 문구는 60자 이하여야 합니다.")
        updates["brand_subtitle"] = cleaned_bsub
    if body.brand_login_subtitle is not None:
        cleaned_lsub = body.brand_login_subtitle.strip()
        if len(cleaned_lsub) > 100:
            raise HTTPException(status_code=400, detail="로그인 화면 설명 문구는 100자 이하여야 합니다.")
        updates["brand_login_subtitle"] = cleaned_lsub
    if body.brand_icon is not None:
        try:
            updates["brand_icon"] = _validate_brand_icon(body.brand_icon)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if body.brand_bot_name is not None:
        cleaned_bot = body.brand_bot_name.strip()
        if len(cleaned_bot) > 48:
            raise HTTPException(status_code=400, detail="봇 발신자 표시명은 48자 이하여야 합니다.")
        updates["brand_bot_name"] = cleaned_bot

    changed_message_templates = False
    if body.bot_message_templates is not None:
        try:
            save_global_message_templates(body.bot_message_templates)
            changed_message_templates = True
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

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
    if changed_message_templates:
        changed_keys.append("bot_message_templates")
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


@router.post("/templates/preview")
def preview_message_template(body: TemplatePreviewRequest) -> dict[str, Any]:
    preview_base_url = db.get_public_base_url() or "https://vulnwatch.example.com"
    if body.kind == "cve":
        sample_cve = {
            "cve_id": "CVE-2024-3094",
            "cvss_score": 10.0,
            "cvss_severity": "CRITICAL",
            "source": "NVD API 2.0",
            "cwe_ids": "CWE-506",
            "ai_summary": "- 영향: XZ Utils 5.6.0 ~ 5.6.1\n- 원인: 빌드 스크립트 백도어를 통한 sshd 인증 우회 및 원격 코드 실행\n- 조치: 즉시 XZ Utils 5.4.x 등 안전한 버전으로 다운그레이드 또는 패치 적용",
            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
            "affected_assets": [
                {"tag": "v4.0.1-ccvm", "matches": [{"product": "xz", "version": "5.6.0"}]}
            ],
            "related_articles": [
                {
                    "source_group": "보호나라",
                    "title": "XZ Utils 백도어 보안 취약점 주의 권고",
                    "link": "https://knvd.krcert.or.kr/detailSecu.do?id=101",
                    "published_at": "2026-12-12T09:00:00+09:00",
                }
            ],
        }
        return {
            "kind": "cve",
            "telegram_html": build_telegram_cve_html(
                sample_cve,
                public_base_url=preview_base_url,
                template_override=body.template,
            ),
            "discord_payload": build_discord_cve_payload(
                sample_cve,
                public_base_url=preview_base_url,
                template_override=body.template,
            ),
            "synology_text": build_synology_cve_text(
                sample_cve,
                public_base_url=preview_base_url,
                template_override=body.template,
            ),
        }

    sample_article = {
        "id": 101,
        "feed_name": "보호나라 보안공지",
        "source_group": "보호나라",
        "title": "OpenSSL 원격 코드 실행 취약점 보안 업데이트 권고",
        "link": "https://knvd.krcert.or.kr/detailSecu.do?id=101",
        "raw_summary": "OpenSSL 3.0.x 버전에서 버퍼 오버리드 취약점이 발견되어 긴급 패치를 권고합니다.",
        "ai_summary": "- 영향: OpenSSL 3.0.0 ~ 3.0.13\n- 원인: SSL/TLS 핸드셰이크 중 메모리 버퍼 오버리드(CRITICAL)\n- 조치: OpenSSL 3.0.14 이상 버전으로 즉시 업데이트",
        "published_at": "2026-12-12T09:30:00+09:00",
        "is_urgent": True,
        "matched_keywords": "긴급, OpenSSL, 원격 코드 실행",
        "cve_ids": "CVE-2024-5535",
        "enriched_cves": [
            {"cve_id": "CVE-2024-5535", "cvss_score": 9.1, "cvss_severity": "CRITICAL"}
        ],
        "affected_assets": [
            {"tag": "v4.0.1-ccvm", "matches": [{"product": "openssl", "version": "3.0.7"}]}
        ],
    }
    return {
        "kind": "article",
        "telegram_html": build_telegram_article_html(
            sample_article,
            public_base_url=preview_base_url,
            template_override=body.template,
        ),
        "discord_payload": build_discord_article_payload(
            sample_article,
            public_base_url=preview_base_url,
            template_override=body.template,
        ),
        "synology_text": build_synology_article_text(
            sample_article,
            public_base_url=preview_base_url,
            template_override=body.template,
        ),
    }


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
        reset_ai_profile_cooldowns()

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
                "ai_profiles": conn.execute("SELECT COUNT(*) FROM ai_profiles").fetchone()[0],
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
