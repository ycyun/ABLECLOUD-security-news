from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.security import require_auth
from app.services.activity_logger import get_actor_name, record_audit_log
from app.services.bot_access import (
    VALID_PLATFORMS,
    VALID_STATUSES,
    delete_bot_user,
    get_bot_user,
    get_bot_user_counts,
    list_bot_users,
    update_bot_user,
    upsert_bot_user,
)

router = APIRouter(prefix="/api/bot-users", tags=["bot-users"], dependencies=[Depends(require_auth)])


class BotUserCreatePayload(BaseModel):
    platform: str = Field(..., pattern="^(telegram|discord|synology)$")
    channel_id: int = Field(default=0, ge=0)
    user_id: str = Field(..., min_length=1, max_length=128)
    status: str = Field(default="approved", pattern="^(pending|approved|blocked)$")
    username: str = Field(default="", max_length=120)
    display_name: str = Field(default="", max_length=120)
    note: str = Field(default="", max_length=500)


class BotUserUpdatePayload(BaseModel):
    status: str | None = Field(default=None, pattern="^(pending|approved|blocked)$")
    note: str | None = Field(default=None, max_length=500)
    channel_id: int | None = Field(default=None, ge=0)


@router.get("")
def get_bot_users(
    status_filter: str = Query(default="", alias="status"),
    platform: str = Query(default=""),
    channel_id: int | None = Query(default=None, ge=0),
    include_global: bool = Query(default=False),
) -> dict[str, Any]:
    st = status_filter.strip().lower()
    if st and st not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail="유효하지 않은 상태 필터입니다.")
    plat = platform.strip().lower()
    if plat and plat not in VALID_PLATFORMS:
        raise HTTPException(status_code=400, detail="유효하지 않은 플랫폼 필터입니다.")

    return {
        "items": list_bot_users(
            status=st,
            platform=plat,
            channel_id=channel_id,
            include_global=include_global,
        ),
        "counts": get_bot_user_counts(platform=plat, channel_id=channel_id),
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_or_upsert_bot_user(
    body: BotUserCreatePayload,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    actor = get_actor_name(user_ctx, default="admin")
    try:
        item = upsert_bot_user(
            body.platform,
            body.user_id,
            channel_id=body.channel_id,
            status=body.status,
            username=body.username,
            display_name=body.display_name,
            note=body.note,
            decided_by=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_log(
        action="bot_user.create",
        resource_type="bot_user",
        resource_id=item["id"],
        resource_name=f"{item['platform']}:ch{item['channel_id']}:{item['user_id']}",
        user_ctx=user_ctx,
        request=request,
        details={
            "platform": item["platform"],
            "channel_id": item["channel_id"],
            "user_id": item["user_id"],
            "status": item["status"],
        },
    )
    return item


@router.patch("/{bot_user_id}")
def patch_bot_user(
    bot_user_id: int,
    body: BotUserUpdatePayload,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    actor = get_actor_name(user_ctx, default="admin")
    try:
        updated = update_bot_user(
            bot_user_id,
            status=body.status,
            note=body.note,
            channel_id=body.channel_id,
            decided_by=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if updated is None:
        raise HTTPException(status_code=404, detail="봇 사용자를 찾을 수 없습니다.")

    record_audit_log(
        action="bot_user.update",
        resource_type="bot_user",
        resource_id=updated["id"],
        resource_name=f"{updated['platform']}:ch{updated['channel_id']}:{updated['user_id']}",
        user_ctx=user_ctx,
        request=request,
        details={
            "platform": updated["platform"],
            "channel_id": updated["channel_id"],
            "user_id": updated["user_id"],
            "status": updated["status"],
            "note": updated["note"],
        },
    )
    return updated


@router.delete("/{bot_user_id}")
def remove_bot_user(
    bot_user_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    existing = get_bot_user(bot_user_id)
    if existing is None or not delete_bot_user(bot_user_id):
        raise HTTPException(status_code=404, detail="봇 사용자를 찾을 수 없습니다.")

    record_audit_log(
        action="bot_user.delete",
        resource_type="bot_user",
        resource_id=bot_user_id,
        resource_name=f"{existing['platform']}:{existing['user_id']}",
        user_ctx=user_ctx,
        request=request,
        details={
            "platform": existing["platform"],
            "user_id": existing["user_id"],
        },
    )
    return {"ok": True}
