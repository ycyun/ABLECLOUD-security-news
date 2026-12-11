from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from app.database import db
from app.security import require_auth
from app.services.activity_logger import record_audit_log
from app.services.asset_matcher import build_asset_impact_groups
from app.services.cve_service import count_impacted_cves_by_tag
from app.services.dispatcher import dispatch_article
from app.services.summarizer import summarize_article

router = APIRouter(prefix="/api", tags=["articles"], dependencies=[Depends(require_auth)])


class DispatchRequest(BaseModel):
    channel_ids: list[int] | None = None


def _hydrate_article(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["is_urgent"] = bool(d.get("is_urgent"))
    d["cve_list"] = [c.strip() for c in (d.get("cve_ids") or "").split(",") if c.strip()]
    d["keyword_list"] = [k.strip() for k in (d.get("matched_keywords") or "").split(",") if k.strip()]
    d["affected_assets"] = db.parse_json_field(d.pop("affected_assets_json", "[]"), [])
    d["asset_impact_groups"] = build_asset_impact_groups(d["affected_assets"])
    return d


@router.get("/stats")
def get_dashboard_stats(
    tz_offset: int | None = Query(default=None, ge=-840, le=840),
) -> dict[str, Any]:
    if tz_offset is not None:
        user_tz = timezone(timedelta(minutes=-tz_offset))
    else:
        user_tz = datetime.now().astimezone().tzinfo or timezone.utc
    now_local = datetime.now(user_tz)
    start_local = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
    start_utc = start_local.astimezone(timezone.utc).isoformat()
    end_utc = (start_local + timedelta(days=1)).astimezone(timezone.utc).isoformat()
    with db.connection() as conn:
        total_articles = conn.execute("SELECT COUNT(*) AS c FROM articles").fetchone()["c"]
        today_articles = conn.execute(
            """
            SELECT COUNT(*) AS c FROM articles
            WHERE (fetched_at >= ? AND fetched_at < ?)
               OR (published_at >= ? AND published_at < ?)
            """,
            (start_utc, end_utc, start_utc, end_utc),
        ).fetchone()["c"]
        urgent_articles = conn.execute("SELECT COUNT(*) AS c FROM articles WHERE is_urgent = 1").fetchone()["c"]
        asset_impacted = conn.execute(
            "SELECT COUNT(*) AS c FROM articles WHERE affected_assets_json != '[]' AND affected_assets_json != ''"
        ).fetchone()["c"]
        active_feeds = conn.execute("SELECT COUNT(*) AS c FROM feeds WHERE enabled = 1").fetchone()["c"]
        total_feeds = conn.execute("SELECT COUNT(*) AS c FROM feeds").fetchone()["c"]
        active_channels = conn.execute("SELECT COUNT(*) AS c FROM channels WHERE enabled = 1").fetchone()["c"]
        active_assets = conn.execute("SELECT COUNT(*) AS c FROM asset_profiles WHERE enabled = 1").fetchone()["c"]
        logs_sent = conn.execute("SELECT COUNT(*) AS c FROM delivery_logs WHERE status = 'sent'").fetchone()["c"]
        logs_failed = conn.execute("SELECT COUNT(*) AS c FROM delivery_logs WHERE status = 'failed'").fetchone()["c"]
        last_sync = conn.execute("SELECT MAX(last_fetched_at) AS t FROM feeds").fetchone()["t"] or ""

    _, total_impacted_cves = count_impacted_cves_by_tag()
    total_logs = logs_sent + logs_failed
    success_rate = round((logs_sent / total_logs) * 100, 1) if total_logs > 0 else 100.0
    return {
        "total_articles": total_articles,
        "today_articles": today_articles,
        "urgent_articles": urgent_articles,
        "asset_impacted_articles": asset_impacted,
        "asset_impacted_cves": total_impacted_cves,
        "active_feeds": active_feeds,
        "total_feeds": total_feeds,
        "active_channels": active_channels,
        "active_asset_profiles": active_assets,
        "logs_sent": logs_sent,
        "logs_failed": logs_failed,
        "delivery_success_rate": success_rate,
        "last_sync_at": last_sync,
    }


@router.get("/articles")
def list_articles(
    source_group: str = Query(default=""),
    search: str = Query(default=""),
    urgent_only: bool = Query(default=False),
    asset_tag: str = Query(default=""),
    asset_impacted_only: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []

    if source_group.strip():
        clauses.append("f.source_group = ?")
        params.append(source_group.strip())
    if urgent_only:
        clauses.append("a.is_urgent = 1")
    if asset_impacted_only:
        clauses.append("a.affected_assets_json != '[]' AND a.affected_assets_json != ''")
    if asset_tag.strip():
        clauses.append("a.affected_assets_json LIKE ?")
        params.append(f'%"{asset_tag.strip()}"%')
    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(a.title LIKE ? OR a.raw_summary LIKE ? OR a.ai_summary LIKE ? OR a.cve_ids LIKE ?)")
        params.extend([like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    offset = (page - 1) * page_size

    with db.connection() as conn:
        total = conn.execute(
            f"SELECT COUNT(*) AS c FROM articles a JOIN feeds f ON f.id = a.feed_id {where_sql}",
            params,
        ).fetchone()["c"]
        rows = conn.execute(
            f"""
            SELECT a.*, f.name AS feed_name, f.source_group
            FROM articles a
            JOIN feeds f ON f.id = a.feed_id
            {where_sql}
            ORDER BY a.published_at DESC, a.id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, page_size, offset],
        ).fetchall()

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [_hydrate_article(r) for r in rows],
    }


@router.post("/articles/{article_id}/summarize")
async def summarize_single_article(
    article_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        row = conn.execute("SELECT * FROM articles WHERE id = ?", (article_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="공지를 찾을 수 없습니다.")

    cve_list = [c.strip() for c in (row["cve_ids"] or "").split(",") if c.strip()]
    summary_text, used_ai = await summarize_article(row["title"], row["raw_summary"], cve_list, force_ai=True)
    with db.connection() as conn:
        conn.execute("UPDATE articles SET ai_summary = ? WHERE id = ?", (summary_text, article_id))
    record_audit_log(
        action="article.summarize",
        resource_type="article",
        resource_id=article_id,
        resource_name=row["title"][:160],
        user_ctx=user_ctx,
        request=request,
        details={"used_ai": used_ai},
    )
    return {"ok": True, "article_id": article_id, "ai_summary": summary_text, "used_ai": used_ai}


@router.post("/articles/{article_id}/dispatch")
async def manual_dispatch_article(
    article_id: int,
    request: Request,
    body: DispatchRequest | None = None,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        row = conn.execute(
            """
            SELECT a.*, f.name AS feed_name, f.source_group
            FROM articles a
            JOIN feeds f ON f.id = a.feed_id
            WHERE a.id = ?
            """,
            (article_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="공지를 찾을 수 없습니다.")

    article = _hydrate_article(row)
    channel_ids = body.channel_ids if body else None
    results = await dispatch_article(article, channel_ids=channel_ids, bypass_filters=True)
    record_audit_log(
        action="article.dispatch",
        resource_type="article",
        resource_id=article_id,
        resource_name=article["title"][:160],
        user_ctx=user_ctx,
        request=request,
        details={
            "sent": sum(1 for r in results if r.get("status") == "sent"),
            "failed": sum(1 for r in results if r.get("status") == "failed"),
        },
    )
    return {"ok": True, "results": results}
