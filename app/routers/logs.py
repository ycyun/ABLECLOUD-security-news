from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.database import db
from app.security import require_auth, sanitize_csv_cell
from app.services.activity_logger import cleanup_old_logs, get_actor_name, record_audit_log, record_auth_log
from app.services.dispatcher import get_channel_by_id, send_article_to_channel

router = APIRouter(prefix="/api/logs", tags=["logs"], dependencies=[Depends(require_auth)])


# ---------- Summary ----------
@router.get("/summary")
def get_logs_summary() -> dict[str, Any]:
    with db.connection() as conn:
        delivery_total = conn.execute("SELECT COUNT(*) AS c FROM delivery_logs").fetchone()["c"]
        delivery_failed = conn.execute("SELECT COUNT(*) AS c FROM delivery_logs WHERE status = 'failed'").fetchone()["c"]

        sync_total = conn.execute("SELECT COUNT(*) AS c FROM sync_logs").fetchone()["c"]
        sync_error = conn.execute("SELECT COUNT(*) AS c FROM sync_logs WHERE status = 'error'").fetchone()["c"]

        auth_total = conn.execute("SELECT COUNT(*) AS c FROM auth_logs").fetchone()["c"]
        auth_failed = conn.execute("SELECT COUNT(*) AS c FROM auth_logs WHERE status = 'failed'").fetchone()["c"]

        audit_total = conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"]
        audit_failed = conn.execute("SELECT COUNT(*) AS c FROM audit_logs WHERE status = 'failed'").fetchone()["c"]

        bot_total = conn.execute("SELECT COUNT(*) AS c FROM bot_command_logs").fetchone()["c"]
        bot_issues = conn.execute(
            "SELECT COUNT(*) AS c FROM bot_command_logs WHERE status != 'ok'"
        ).fetchone()["c"]

    return {
        "delivery": {"total": delivery_total, "issues": delivery_failed},
        "sync": {"total": sync_total, "issues": sync_error},
        "auth": {"total": auth_total, "issues": auth_failed},
        "audit": {"total": audit_total, "issues": audit_failed},
        "bot_commands": {"total": bot_total, "issues": bot_issues},
    }


@router.post("/cleanup")
def run_log_retention_cleanup(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    deleted = cleanup_old_logs(user_ctx=user_ctx, request=request)
    return {"ok": True, **deleted}


# ---------- 1. Delivery Logs (Backwards-Compatible /api/logs) ----------
@router.get("")
def list_delivery_logs(
    response: Response,
    status_filter: str = Query(default="", alias="status"),
    platform: str = Query(default=""),
    search: str = Query(default=""),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status_filter.strip():
        clauses.append("status = ?")
        params.append(status_filter.strip())
    if platform.strip():
        clauses.append("platform = ?")
        params.append(platform.strip())
    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(channel_name LIKE ? OR target_title LIKE ? OR error_message LIKE ?)")
        params.extend([like, like, like])
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.connection() as conn:
        total = conn.execute(f"SELECT COUNT(*) AS c FROM delivery_logs {where_sql}", params).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM delivery_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    response.headers["X-Total-Count"] = str(total)
    return [dict(r) for r in rows]


@router.post("/{log_id}/retry")
async def retry_delivery_log(
    log_id: int,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        log_row = conn.execute("SELECT * FROM delivery_logs WHERE id = ?", (log_id,)).fetchone()
        if not log_row:
            raise HTTPException(status_code=404, detail="로그를 찾을 수 없습니다.")
        if not log_row["article_id"] or not log_row["channel_id"]:
            raise HTTPException(status_code=400, detail="원본 공지 또는 채널 정보가 없어 재전송할 수 없습니다.")
        art_row = conn.execute(
            """
            SELECT a.*, f.name AS feed_name, f.source_group
            FROM articles a JOIN feeds f ON f.id = a.feed_id
            WHERE a.id = ?
            """,
            (log_row["article_id"],),
        ).fetchone()
    channel = get_channel_by_id(log_row["channel_id"])
    if not art_row or not channel:
        raise HTTPException(status_code=404, detail="원본 공지 또는 채널이 삭제되었습니다.")

    article = dict(art_row)
    article["is_urgent"] = bool(article.get("is_urgent"))
    article["affected_assets"] = db.parse_json_field(article.pop("affected_assets_json", "[]"), [])
    res = await send_article_to_channel(article, channel)
    record_audit_log(
        action="delivery.retry",
        resource_type="logs",
        resource_id=log_id,
        resource_name=log_row["target_title"] or f"log#{log_id}",
        user_ctx=user_ctx,
        request=request,
        status="success" if res.get("status") == "sent" else "failed",
        details={"channel": channel["name"], "platform": channel["platform"], "error": res.get("error", "")},
    )
    return res


@router.delete("")
def clear_delivery_logs(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        cur = conn.execute("DELETE FROM delivery_logs")
        deleted = cur.rowcount
    record_audit_log(
        action="logs.clear",
        resource_type="logs",
        resource_name="delivery_logs",
        user_ctx=user_ctx,
        request=request,
        details={"category": "delivery", "deleted": deleted},
    )
    return {"ok": True, "deleted": deleted}


# ---------- 2. Sync / Collection Logs ----------
@router.get("/sync")
def list_sync_logs(
    response: Response,
    status_filter: str = Query(default="", alias="status"),
    trigger_type: str = Query(default=""),
    search: str = Query(default=""),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status_filter.strip():
        clauses.append("status = ?")
        params.append(status_filter.strip())
    if trigger_type.strip():
        clauses.append("trigger_type = ?")
        params.append(trigger_type.strip())
    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(feed_name LIKE ? OR source_group LIKE ? OR actor LIKE ? OR error_message LIKE ?)")
        params.extend([like, like, like, like])
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.connection() as conn:
        total = conn.execute(f"SELECT COUNT(*) AS c FROM sync_logs {where_sql}", params).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM sync_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    response.headers["X-Total-Count"] = str(total)
    result = []
    for r in rows:
        d = dict(r)
        d["initial_sync_skipped"] = bool(d.get("initial_sync_skipped"))
        result.append(d)
    return result


@router.delete("/sync")
def clear_sync_logs(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        cur = conn.execute("DELETE FROM sync_logs")
        deleted = cur.rowcount
    record_audit_log(
        action="logs.clear",
        resource_type="logs",
        resource_name="sync_logs",
        user_ctx=user_ctx,
        request=request,
        details={"category": "sync", "deleted": deleted},
    )
    return {"ok": True, "deleted": deleted}


# ---------- 3. Auth / Login Logs ----------
@router.get("/auth")
def list_auth_logs(
    response: Response,
    status_filter: str = Query(default="", alias="status"),
    event_type: str = Query(default=""),
    search: str = Query(default=""),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status_filter.strip():
        clauses.append("status = ?")
        params.append(status_filter.strip())
    if event_type.strip():
        clauses.append("event_type = ?")
        params.append(event_type.strip())
    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(username LIKE ? OR client_ip LIKE ? OR detail LIKE ? OR user_agent LIKE ?)")
        params.extend([like, like, like, like])
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.connection() as conn:
        total = conn.execute(f"SELECT COUNT(*) AS c FROM auth_logs {where_sql}", params).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM auth_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    response.headers["X-Total-Count"] = str(total)
    return [dict(r) for r in rows]


@router.delete("/auth")
def clear_auth_logs(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        cur = conn.execute("DELETE FROM auth_logs")
        deleted = cur.rowcount
    record_audit_log(
        action="logs.clear",
        resource_type="logs",
        resource_name="auth_logs",
        user_ctx=user_ctx,
        request=request,
        details={"category": "auth", "deleted": deleted, "sentinel": True},
    )
    record_auth_log(
        event_type="logs_clear",
        username=get_actor_name(user_ctx),
        status="success",
        request=request,
        detail=f"인증 로그 {deleted}건 초기화 (감사 기록 보존)",
    )
    return {"ok": True, "deleted": deleted}


# ---------- 4. Audit Logs ----------
@router.get("/audit")
def list_audit_logs(
    response: Response,
    status_filter: str = Query(default="", alias="status"),
    resource_type: str = Query(default=""),
    action: str = Query(default=""),
    search: str = Query(default=""),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status_filter.strip():
        clauses.append("status = ?")
        params.append(status_filter.strip())
    if resource_type.strip():
        clauses.append("resource_type = ?")
        params.append(resource_type.strip())
    if action.strip():
        clauses.append("action = ?")
        params.append(action.strip())
    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(actor LIKE ? OR action LIKE ? OR resource_name LIKE ? OR client_ip LIKE ? OR details_json LIKE ?)"
        )
        params.extend([like, like, like, like, like])
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.connection() as conn:
        total = conn.execute(f"SELECT COUNT(*) AS c FROM audit_logs {where_sql}", params).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    response.headers["X-Total-Count"] = str(total)
    result = []
    for r in rows:
        d = dict(r)
        d["details"] = db.parse_json_field(d.pop("details_json", "{}"), {})
        result.append(d)
    return result


@router.delete("/audit")
def clear_audit_logs(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        cur = conn.execute("DELETE FROM audit_logs")
        deleted = cur.rowcount
    record_audit_log(
        action="logs.clear",
        resource_type="logs",
        resource_name="audit_logs",
        user_ctx=user_ctx,
        request=request,
        details={"category": "audit", "deleted": deleted, "sentinel": True},
    )
    return {"ok": True, "deleted": deleted}


# ---------- 5. Bot Command / Webhook Logs ----------
@router.get("/bot-commands")
def list_bot_command_logs(
    response: Response,
    status_filter: str = Query(default="", alias="status"),
    platform: str = Query(default=""),
    search: str = Query(default=""),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status_filter.strip():
        clauses.append("status = ?")
        params.append(status_filter.strip())
    if platform.strip():
        clauses.append("platform = ?")
        params.append(platform.strip())
    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(command LIKE ? OR raw_text LIKE ? OR sender LIKE ? OR channel_ref LIKE ? OR error_message LIKE ?)"
        )
        params.extend([like, like, like, like, like])
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.connection() as conn:
        total = conn.execute(f"SELECT COUNT(*) AS c FROM bot_command_logs {where_sql}", params).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM bot_command_logs {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    response.headers["X-Total-Count"] = str(total)
    return [dict(r) for r in rows]


@router.delete("/bot-commands")
def clear_bot_command_logs(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    with db.connection() as conn:
        cur = conn.execute("DELETE FROM bot_command_logs")
        deleted = cur.rowcount
    record_audit_log(
        action="logs.clear",
        resource_type="logs",
        resource_name="bot_command_logs",
        user_ctx=user_ctx,
        request=request,
        details={"category": "bot_commands", "deleted": deleted},
    )
    return {"ok": True, "deleted": deleted}


# ---------- Export (CSV / JSON) ----------
_EXPORT_CONFIG: dict[str, tuple[str, list[str]]] = {
    "delivery": (
        "delivery_logs",
        ["id", "sent_at", "status", "platform", "channel_name", "target_title", "error_message", "article_id", "channel_id"],
    ),
    "sync": (
        "sync_logs",
        [
            "id",
            "created_at",
            "trigger_type",
            "status",
            "source_group",
            "feed_name",
            "fetched_entries",
            "new_articles",
            "enriched_cves",
            "dispatched",
            "duration_ms",
            "actor",
            "error_message",
        ],
    ),
    "auth": (
        "auth_logs",
        ["id", "created_at", "event_type", "status", "username", "client_ip", "user_agent", "detail"],
    ),
    "audit": (
        "audit_logs",
        ["id", "created_at", "actor", "action", "resource_type", "resource_id", "resource_name", "status", "client_ip", "details_json"],
    ),
    "bot_commands": (
        "bot_command_logs",
        ["id", "created_at", "platform", "channel_ref", "sender", "command", "raw_text", "status", "duration_ms", "client_ip", "error_message", "response_preview"],
    ),
}


@router.get("/export")
def export_logs(
    category: str = Query(default="delivery", pattern="^(delivery|sync|auth|audit|bot_commands)$"),
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    limit: int = Query(default=1000, ge=1, le=5000),
) -> Response:
    table, columns = _EXPORT_CONFIG[category]
    with db.connection() as conn:
        rows = conn.execute(f"SELECT * FROM {table} ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    items = [dict(r) for r in rows]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if format == "json":
        filename = f"vulnwatch_{category}_logs_{stamp}.json"
        content = json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8")
        return Response(
            content=content,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([sanitize_csv_cell(col) for col in columns])
    for row in items:
        writer.writerow([sanitize_csv_cell(row.get(col, "")) for col in columns])
    filename = f"vulnwatch_{category}_logs_{stamp}.csv"
    return Response(
        content=buf.getvalue().encode("utf-8-sig"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
