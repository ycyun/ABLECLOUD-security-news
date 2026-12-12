from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.database import TRIAGE_RESOLVED_STATUSES, TRIAGE_VALID_STATUSES, db, utc_now_iso
from app.security import require_auth
from app.services.activity_logger import get_actor_name, record_audit_log
from app.services.cve_service import list_detected_cves, normalize_cve_id
from app.services.pattern_matcher import (
    MAX_TRIAGE_PATTERN_LEN,
    MAX_UNBOUNDED_QUANTIFIERS,
    VALID_MATCH_MODES,
    _resolve_match_mode,
    _validate_safe_regex,
    match_asset_tags_by_pattern,
)

router = APIRouter(prefix="/api/triage", tags=["triage"], dependencies=[Depends(require_auth)])


class TriagePreviewRequest(BaseModel):
    pattern: str = ""
    mode: str = "auto"
    scope: str = "impacted_only"
    cve_id: str = ""
    cve_ids: list[str] | None = None


class TriageBulkRequest(BaseModel):
    cve_ids: list[str] = Field(..., min_length=1, max_length=500)
    asset_tags: list[str] = Field(default_factory=list)
    pattern: str = Field(default="", max_length=200)
    mode: str = Field(default="auto")
    scope: str = Field(default="impacted_only")
    status: str
    note: str | None = Field(default=None, max_length=1000)


def _normalize_cve_inputs(cve_id: str = "", cve_ids: list[str] | None = None) -> list[str]:
    raw_list: list[str] = []
    if cve_id and cve_id.strip():
        raw_list.append(cve_id)
    if cve_ids:
        raw_list.extend(cve_ids)

    normalized: list[str] = []
    seen: set[str] = set()
    for raw in raw_list:
        cleaned = str(raw or "").strip()
        if not cleaned:
            continue
        cid = normalize_cve_id(cleaned)
        if cid not in seen:
            seen.add(cid)
            normalized.append(cid)
    return normalized


def _resolve_candidate_tags(scope: str, normalized_cves: list[str]) -> list[str]:
    if scope == "impacted_only" and normalized_cves:
        detected = list_detected_cves(limit=10000)
        by_cid = {it["cve_id"].upper(): (it.get("affected_tags") or []) for it in detected}
        candidates: list[str] = []
        seen: set[str] = set()
        for cid in normalized_cves:
            for tag in by_cid.get(cid.upper(), ()):
                if tag and tag not in seen:
                    seen.add(tag)
                    candidates.append(tag)
        return candidates

    with db.connection() as conn:
        rows = conn.execute("SELECT tag FROM asset_profiles ORDER BY tag ASC").fetchall()
    return [r["tag"] for r in rows if r["tag"]]


@router.get("")
def list_triage_records(
    cve_id: str = Query(default=""),
    asset_tag: str = Query(default=""),
    status: str = Query(default=""),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []

    if cve_id.strip():
        clauses.append("cve_id = ?")
        params.append(cve_id.strip().upper())
    if asset_tag.strip():
        clauses.append("asset_tag = ?")
        params.append(asset_tag.strip())
    if status.strip():
        st = status.strip().lower()
        if st not in TRIAGE_VALID_STATUSES:
            raise HTTPException(status_code=400, detail=f"유효하지 않은 조치 상태입니다: {status}")
        clauses.append("status = ?")
        params.append(st)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.connection() as conn:
        rows = conn.execute(
            f"SELECT * FROM cve_asset_triage {where_sql} ORDER BY updated_at DESC, id DESC",
            params,
        ).fetchall()

    items = [dict(r) for r in rows]
    counts: dict[str, int] = {st: 0 for st in TRIAGE_VALID_STATUSES}
    counts["unresolved"] = 0
    counts["resolved"] = 0
    for item in items:
        st = item.get("status") if item.get("status") in TRIAGE_VALID_STATUSES else "open"
        counts[st] += 1
        if st in TRIAGE_RESOLVED_STATUSES:
            counts["resolved"] += 1
        else:
            counts["unresolved"] += 1

    return {
        "items": items,
        "total": len(items),
        "counts": counts,
    }


@router.post("/preview-tags")
def preview_triage_tags(body: TriagePreviewRequest) -> dict[str, Any]:
    if body.scope not in {"impacted_only", "all_assets"}:
        raise HTTPException(status_code=400, detail="scope는 'impacted_only' 또는 'all_assets'여야 합니다.")

    try:
        normalized_cves = _normalize_cve_inputs(body.cve_id, body.cve_ids)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    candidates = _resolve_candidate_tags(body.scope, normalized_cves)
    try:
        matched_tags = match_asset_tags_by_pattern(candidates, body.pattern, mode=body.mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "pattern": (body.pattern or "").strip(),
        "mode": body.mode,
        "resolved_mode": _resolve_match_mode(body.pattern, body.mode),
        "scope": body.scope,
        "total_candidates": len(candidates),
        "matched_count": len(matched_tags),
        "matched_tags": matched_tags,
        "candidates": candidates,
    }


@router.post("/bulk")
def bulk_upsert_triage(
    body: TriageBulkRequest,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    if body.scope not in {"impacted_only", "all_assets"}:
        raise HTTPException(status_code=400, detail="scope는 'impacted_only' 또는 'all_assets'여야 합니다.")
    if body.status not in TRIAGE_VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"유효하지 않은 조치 상태입니다: {body.status}")

    try:
        normalized_cves = _normalize_cve_inputs(cve_ids=body.cve_ids)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not normalized_cves:
        raise HTTPException(status_code=400, detail="최소 1개 이상의 유효한 CVE ID가 필요합니다.")

    if body.asset_tags:
        target_tags: list[str] = []
        seen_tags: set[str] = set()
        for raw_tag in body.asset_tags:
            cleaned_tag = str(raw_tag or "").strip()
            if cleaned_tag and cleaned_tag not in seen_tags:
                seen_tags.add(cleaned_tag)
                target_tags.append(cleaned_tag)
    else:
        candidates = _resolve_candidate_tags(body.scope, normalized_cves)
        try:
            target_tags = match_asset_tags_by_pattern(candidates, body.pattern, mode=body.mode)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not target_tags:
        raise HTTPException(status_code=400, detail="조치 상태를 변경할 대상 자산 태그가 없습니다.")

    actor_name = get_actor_name(user_ctx, default="anonymous")
    now = utc_now_iso()
    note_val = body.note.strip() if body.note is not None else None

    updated_count = 0
    with db.connection() as conn:
        for cid in normalized_cves:
            for tag in target_tags:
                if note_val is None:
                    conn.execute(
                        """
                        INSERT INTO cve_asset_triage (cve_id, asset_tag, status, note, updated_by, updated_at)
                        VALUES (?, ?, ?, '', ?, ?)
                        ON CONFLICT(cve_id, asset_tag) DO UPDATE SET
                            status = excluded.status,
                            note = cve_asset_triage.note,
                            updated_by = excluded.updated_by,
                            updated_at = excluded.updated_at
                        """,
                        (cid, tag, body.status, actor_name, now),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO cve_asset_triage (cve_id, asset_tag, status, note, updated_by, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(cve_id, asset_tag) DO UPDATE SET
                            status = excluded.status,
                            note = excluded.note,
                            updated_by = excluded.updated_by,
                            updated_at = excluded.updated_at
                        """,
                        (cid, tag, body.status, note_val, actor_name, now),
                    )
                updated_count += 1

    db.bump_cve_cache_version()
    record_audit_log(
        action="triage.bulk_update",
        resource_type="triage",
        resource_name=", ".join(normalized_cves[:5]) + ("..." if len(normalized_cves) > 5 else ""),
        user_ctx=user_ctx,
        request=request,
        details={
            "cve_ids": normalized_cves[:20],
            "asset_tags": target_tags[:50],
            "status": body.status,
            "updated_count": updated_count,
            "pattern": (body.pattern or "").strip(),
            "mode": body.mode,
        },
    )
    return {
        "ok": True,
        "updated_count": updated_count,
        "cve_ids": normalized_cves,
        "asset_tags": target_tags,
        "status": body.status,
        "note": note_val,
    }
