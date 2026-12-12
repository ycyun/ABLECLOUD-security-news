from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.database import db, utc_now_iso
from app.network_policy import validate_outbound_url
from app.security import require_auth
from app.services.activity_logger import get_actor_name, record_audit_log
from app.services.rss_fetcher import sync_all_enabled_feeds, sync_single_feed

router = APIRouter(prefix="/api/feeds", tags=["feeds"], dependencies=[Depends(require_auth)])


class FeedCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    source_group: str = Field(default="사용자 정의", max_length=60)
    url: str = Field(..., min_length=8, max_length=500)
    enabled: bool = True


class FeedUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    source_group: str | None = Field(default=None, max_length=60)
    url: str | None = Field(default=None, min_length=8, max_length=500)
    enabled: bool | None = None


@router.get("")
def list_feeds() -> list[dict[str, Any]]:
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT f.*, (SELECT COUNT(*) FROM articles a WHERE a.feed_id = f.id) AS article_count
            FROM feeds f
            ORDER BY f.id ASC
            """
        ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["enabled"] = bool(d["enabled"])
        d["initialized"] = bool(d["initialized"])
        result.append(d)
    return result


@router.post("", status_code=status.HTTP_201_CREATED)
def create_feed(
    body: FeedCreate,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    try:
        url = validate_outbound_url(body.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utc_now_iso()
    try:
        with db.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO feeds (name, source_group, url, enabled, initialized, created_at)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (body.name.strip(), body.source_group.strip() or "사용자 정의", url, 1 if body.enabled else 0, now),
            )
            row = conn.execute("SELECT * FROM feeds WHERE id = ?", (cur.lastrowid,)).fetchone()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"피드를 등록할 수 없습니다(중복 URL 확인): {exc}") from exc

    d = dict(row)
    d["enabled"] = bool(d["enabled"])
    d["initialized"] = bool(d["initialized"])
    d["article_count"] = 0
    record_audit_log(
        action="feed.create",
        resource_type="feed",
        resource_id=d["id"],
        resource_name=d["name"],
        user_ctx=user_ctx,
        request=request,
        details={"source_group": d["source_group"], "url": d["url"], "enabled": d["enabled"]},
    )
    return d


@router.put("/{feed_id}")
def update_feed(
    feed_id: int,
    body: FeedUpdate,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        existing = conn.execute("SELECT * FROM feeds WHERE id = ?", (feed_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="피드를 찾을 수 없습니다.")

        name = body.name.strip() if body.name is not None else existing["name"]
        source_group = body.source_group.strip() if body.source_group is not None else existing["source_group"]
        if body.url is not None:
            try:
                url = validate_outbound_url(body.url)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            url = existing["url"]
        enabled = (1 if body.enabled else 0) if body.enabled is not None else existing["enabled"]

        try:
            conn.execute(
                "UPDATE feeds SET name = ?, source_group = ?, url = ?, enabled = ? WHERE id = ?",
                (name, source_group, url, enabled, feed_id),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=400, detail=f"피드를 수정할 수 없습니다(중복 URL 확인): {exc}") from exc
        row = conn.execute("SELECT * FROM feeds WHERE id = ?", (feed_id,)).fetchone()
    d = dict(row)
    d["enabled"] = bool(d["enabled"])
    d["initialized"] = bool(d["initialized"])
    record_audit_log(
        action="feed.update",
        resource_type="feed",
        resource_id=feed_id,
        resource_name=d["name"],
        user_ctx=user_ctx,
        request=request,
        details={"source_group": d["source_group"], "enabled": d["enabled"]},
    )
    return d


@router.delete("/{feed_id}")
def delete_feed(
    feed_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        existing = conn.execute("SELECT name, url FROM feeds WHERE id = ?", (feed_id,)).fetchone()
        cur = conn.execute("DELETE FROM feeds WHERE id = ?", (feed_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="피드를 찾을 수 없습니다.")
    db.bump_cve_cache_version()
    record_audit_log(
        action="feed.delete",
        resource_type="feed",
        resource_id=feed_id,
        resource_name=existing["name"] if existing else f"feed#{feed_id}",
        user_ctx=user_ctx,
        request=request,
        details={"url": existing["url"] if existing else ""},
    )
    return {"ok": True}


@router.post("/sync")
async def sync_all_feeds(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    actor = get_actor_name(user_ctx, default="anonymous")
    results = await sync_all_enabled_feeds(notify=True, trigger_type="manual_all", actor=actor)
    new_articles = sum(r.get("new_articles", 0) for r in results)
    dispatched = sum(r.get("dispatched", 0) for r in results)
    record_audit_log(
        action="feed.sync_all",
        resource_type="feed",
        resource_name="전체 활성 RSS 피드",
        user_ctx=user_ctx,
        request=request,
        details={"synced_feeds": len(results), "new_articles": new_articles, "dispatched": dispatched},
    )
    return {
        "ok": True,
        "synced_feeds": len(results),
        "new_articles": new_articles,
        "dispatched": dispatched,
        "results": results,
    }


@router.post("/{feed_id}/sync")
async def sync_one_feed(
    feed_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    actor = get_actor_name(user_ctx, default="anonymous")
    try:
        res = await sync_single_feed(feed_id, notify=True, trigger_type="manual_single", actor=actor)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit_log(
        action="feed.sync",
        resource_type="feed",
        resource_id=feed_id,
        resource_name=res.get("feed_name", f"feed#{feed_id}"),
        user_ctx=user_ctx,
        request=request,
        status="success" if res.get("status") == "ok" else "failed",
        details={
            "new_articles": res.get("new_articles", 0),
            "dispatched": res.get("dispatched", 0),
            "error": res.get("error", ""),
        },
    )
    return res
