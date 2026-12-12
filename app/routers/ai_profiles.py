from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.database import db, utc_now_iso
from app.network_policy import validate_outbound_url
from app.security import (
    decrypt_secret_safe,
    encrypt_secret,
    is_masked_placeholder,
    mask_secret,
    require_auth,
    validate_http_url,
)
from app.services.activity_logger import record_audit_log
from app.services.summarizer import (
    VALID_AI_PROVIDERS,
    get_profile_cooldown_remaining,
    list_provider_models,
    reset_ai_profile_cooldowns,
    resolve_provider_base_url,
    test_single_ai_profile,
)

router = APIRouter(prefix="/api/ai-profiles", tags=["ai-profiles"], dependencies=[Depends(require_auth)])

_PROVIDER_PATTERN = "^(openai|google|openai_compatible|ollama)$"


class AiProfileCreatePayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    provider: str = Field(..., pattern=_PROVIDER_PATTERN)
    base_url: str = Field(default="", max_length=300)
    api_key: str = Field(default="", max_length=500)
    model: str = Field(..., min_length=1, max_length=120)
    enabled: bool = True


class AiProfileUpdatePayload(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    provider: str | None = Field(default=None, pattern=_PROVIDER_PATTERN)
    base_url: str | None = Field(default=None, max_length=300)
    api_key: str | None = Field(default=None, max_length=500)
    clear_api_key: bool = False
    model: str | None = Field(default=None, min_length=1, max_length=120)
    enabled: bool | None = None


class AiProfileReorderPayload(BaseModel):
    ordered_ids: list[int] = Field(..., min_length=1)


class AiProfileModelsProbePayload(BaseModel):
    provider: str = Field(..., pattern=_PROVIDER_PATTERN)
    base_url: str = Field(default="", max_length=300)
    api_key: str = Field(default="", max_length=500)
    profile_id: int | None = None


def _sanitize_profile_row(row: Any) -> dict[str, Any]:
    d = dict(row)
    pid = int(d["id"])
    plain_key = decrypt_secret_safe(d.get("api_key_enc") or "")
    rem_cd = get_profile_cooldown_remaining(pid)
    prov = d["provider"]
    raw_url = (d.get("base_url") or "").strip()
    return {
        "id": pid,
        "name": d["name"],
        "provider": prov,
        "base_url": raw_url,
        "effective_base_url": resolve_provider_base_url(prov, raw_url),
        "api_key": mask_secret(plain_key) if plain_key else "",
        "api_key_set": bool(plain_key),
        "model": d["model"],
        "enabled": bool(d["enabled"]),
        "priority": int(d["priority"]),
        "last_status": d.get("last_status") or "idle",
        "last_error": d.get("last_error") or "",
        "last_used_at": d.get("last_used_at") or "",
        "in_cooldown": rem_cd > 0,
        "cooldown_remaining_sec": rem_cd,
        "created_at": d.get("created_at") or "",
        "updated_at": d.get("updated_at") or "",
    }


def _renormalize_priorities(conn: Any) -> None:
    rows = conn.execute("SELECT id FROM ai_profiles ORDER BY priority ASC, id ASC").fetchall()
    for idx, r in enumerate(rows, start=1):
        conn.execute("UPDATE ai_profiles SET priority = ? WHERE id = ?", (idx, r["id"]))


def _validate_profile_inputs(
    *,
    provider: str,
    raw_base_url: str,
    plain_api_key: str,
    model: str,
    enabled: bool,
) -> str:
    prov = provider.strip().lower()
    if prov not in VALID_AI_PROVIDERS:
        raise HTTPException(status_code=400, detail=f"지원하지 않는 프로바이더입니다: {provider}")
    if not model.strip():
        raise HTTPException(status_code=400, detail="모델명을 입력해 주세요.")

    cleaned_custom_url = raw_base_url.strip().rstrip("/")
    if cleaned_custom_url and "://" not in cleaned_custom_url:
        cleaned_custom_url = resolve_provider_base_url(prov, cleaned_custom_url)
    if prov == "openai_compatible" and not cleaned_custom_url:
        raise HTTPException(status_code=400, detail="OpenAI Compatible 프로바이더는 Base URL을 입력해야 합니다.")

    effective_url = resolve_provider_base_url(prov, cleaned_custom_url)
    try:
        validate_http_url(effective_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if prov in {"openai", "google"} and not plain_api_key.strip():
        raise HTTPException(status_code=400, detail="선택한 프로바이더는 API Key가 필수입니다.")

    if enabled:
        try:
            validate_outbound_url(effective_url)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"{exc} — 로컬/사설 IP로 해석되는 도메인인 경우 '관리자 설정 > 보안 · 접근 제어 > 네트워크 IP · CIDR'의 "
                    "Outbound 허용 예외 대역에 해당 서버 IP/32를 추가해 주세요."
                ),
            ) from exc

    return cleaned_custom_url


@router.get("")
def list_ai_profiles() -> list[dict[str, Any]]:
    with db.connection() as conn:
        rows = conn.execute("SELECT * FROM ai_profiles ORDER BY priority ASC, id ASC").fetchall()
    return [_sanitize_profile_row(r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_ai_profile(
    body: AiProfileCreatePayload,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    plain_key = body.api_key.strip()
    if is_masked_placeholder(plain_key):
        plain_key = ""

    cleaned_url = _validate_profile_inputs(
        provider=body.provider,
        raw_base_url=body.base_url,
        plain_api_key=plain_key,
        model=body.model,
        enabled=body.enabled,
    )
    enc_key = encrypt_secret(plain_key) if plain_key else ""
    now = utc_now_iso()

    with db.connection() as conn:
        max_p = conn.execute("SELECT COALESCE(MAX(priority), 0) AS mp FROM ai_profiles").fetchone()["mp"]
        next_priority = int(max_p or 0) + 1
        cur = conn.execute(
            """
            INSERT INTO ai_profiles (
                name, provider, base_url, api_key_enc, model, enabled, priority,
                last_status, last_error, last_used_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'idle', '', '', ?, ?)
            """,
            (
                body.name.strip(),
                body.provider.strip().lower(),
                cleaned_url,
                enc_key,
                body.model.strip(),
                1 if body.enabled else 0,
                next_priority,
                now,
                now,
            ),
        )
        new_id = int(cur.lastrowid)
        _renormalize_priorities(conn)
        row = conn.execute("SELECT * FROM ai_profiles WHERE id = ?", (new_id,)).fetchone()

    assert row is not None
    item = _sanitize_profile_row(row)
    record_audit_log(
        action="ai_profile.create",
        resource_type="ai_profile",
        resource_id=new_id,
        resource_name=item["name"],
        user_ctx=user_ctx,
        request=request,
        details={
            "provider": item["provider"],
            "model": item["model"],
            "enabled": item["enabled"],
            "priority": item["priority"],
        },
    )
    return item


@router.put("/{profile_id}")
def update_ai_profile(
    profile_id: int,
    body: AiProfileUpdatePayload,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        existing = conn.execute("SELECT * FROM ai_profiles WHERE id = ?", (profile_id,)).fetchone()
    if existing is None:
        raise HTTPException(status_code=404, detail="AI 프로필을 찾을 수 없습니다.")

    next_name = body.name.strip() if body.name is not None else existing["name"]
    next_provider = body.provider.strip().lower() if body.provider is not None else existing["provider"]
    next_raw_url = body.base_url if body.base_url is not None else (existing["base_url"] or "")
    next_model = body.model.strip() if body.model is not None else existing["model"]
    next_enabled = body.enabled if body.enabled is not None else bool(existing["enabled"])

    existing_plain_key = decrypt_secret_safe(existing["api_key_enc"] or "")
    if body.clear_api_key:
        next_plain_key = ""
    elif body.api_key is not None and body.api_key.strip() and not is_masked_placeholder(body.api_key):
        next_plain_key = body.api_key.strip()
    else:
        next_plain_key = existing_plain_key

    cleaned_url = _validate_profile_inputs(
        provider=next_provider,
        raw_base_url=next_raw_url,
        plain_api_key=next_plain_key,
        model=next_model,
        enabled=next_enabled,
    )
    enc_key = encrypt_secret(next_plain_key) if next_plain_key else ""
    now = utc_now_iso()

    with db.connection() as conn:
        conn.execute(
            """
            UPDATE ai_profiles
            SET name = ?, provider = ?, base_url = ?, api_key_enc = ?,
                model = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                next_name,
                next_provider,
                cleaned_url,
                enc_key,
                next_model,
                1 if next_enabled else 0,
                now,
                profile_id,
            ),
        )
        row = conn.execute("SELECT * FROM ai_profiles WHERE id = ?", (profile_id,)).fetchone()

    reset_ai_profile_cooldowns(profile_id)
    assert row is not None
    item = _sanitize_profile_row(row)
    record_audit_log(
        action="ai_profile.update",
        resource_type="ai_profile",
        resource_id=profile_id,
        resource_name=item["name"],
        user_ctx=user_ctx,
        request=request,
        details={
            "provider": item["provider"],
            "model": item["model"],
            "enabled": item["enabled"],
        },
    )
    return item


@router.delete("/{profile_id}")
def delete_ai_profile(
    profile_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        existing = conn.execute("SELECT * FROM ai_profiles WHERE id = ?", (profile_id,)).fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="AI 프로필을 찾을 수 없습니다.")
        conn.execute("DELETE FROM ai_profiles WHERE id = ?", (profile_id,))
        _renormalize_priorities(conn)

    reset_ai_profile_cooldowns(profile_id)
    record_audit_log(
        action="ai_profile.delete",
        resource_type="ai_profile",
        resource_id=profile_id,
        resource_name=existing["name"],
        user_ctx=user_ctx,
        request=request,
        details={"provider": existing["provider"], "model": existing["model"]},
    )
    return {"ok": True}


@router.post("/reorder")
def reorder_ai_profiles(
    body: AiProfileReorderPayload,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> list[dict[str, Any]]:
    now = utc_now_iso()
    with db.connection() as conn:
        existing_rows = conn.execute("SELECT id FROM ai_profiles ORDER BY priority ASC, id ASC").fetchall()
        existing_ids = [int(r["id"]) for r in existing_rows]
        existing_set = set(existing_ids)

        seen: set[int] = set()
        ordered: list[int] = []
        for pid in body.ordered_ids:
            p_int = int(pid)
            if p_int in existing_set and p_int not in seen:
                seen.add(p_int)
                ordered.append(p_int)
        for pid in existing_ids:
            if pid not in seen:
                ordered.append(pid)

        for idx, pid in enumerate(ordered, start=1):
            conn.execute(
                "UPDATE ai_profiles SET priority = ?, updated_at = ? WHERE id = ?",
                (idx, now, pid),
            )
        updated_rows = conn.execute("SELECT * FROM ai_profiles ORDER BY priority ASC, id ASC").fetchall()

    record_audit_log(
        action="ai_profile.reorder",
        resource_type="ai_profile",
        resource_name="AI 프로필 우선순위",
        user_ctx=user_ctx,
        request=request,
        details={"ordered_ids": ordered},
    )
    return [_sanitize_profile_row(r) for r in updated_rows]


@router.post("/models")
async def probe_ai_provider_models(body: AiProfileModelsProbePayload) -> dict[str, Any]:
    resolved_key = body.api_key.strip()
    if (not resolved_key or is_masked_placeholder(resolved_key)) and body.profile_id:
        with db.connection() as conn:
            row = conn.execute(
                "SELECT api_key_enc FROM ai_profiles WHERE id = ?",
                (int(body.profile_id),),
            ).fetchone()
        if row is not None:
            resolved_key = decrypt_secret_safe(row["api_key_enc"] or "")

    return await list_provider_models(
        body.provider,
        base_url=body.base_url,
        api_key=resolved_key,
    )


@router.post("/{profile_id}/test")
async def test_ai_profile_endpoint(
    profile_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    try:
        res = await test_single_ai_profile(profile_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    record_audit_log(
        action="ai_profile.test",
        resource_type="ai_profile",
        resource_id=profile_id,
        resource_name=res.get("profile_name", f"profile#{profile_id}"),
        user_ctx=user_ctx,
        request=request,
        status="success" if res.get("ok") else "failed",
        details={
            "provider": res.get("provider", ""),
            "model": res.get("model", ""),
            "latency_ms": res.get("latency_ms", 0),
            "error": res.get("error", ""),
        },
    )
    return res
