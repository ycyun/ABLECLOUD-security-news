from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from app.database import TRIAGE_VALID_STATUSES
from app.security import require_auth
from app.services.activity_logger import record_audit_log
from app.services.cve_service import cve_batch_manager, list_detected_cves, lookup_and_summarize_cve
from app.services.dispatcher import dispatch_cve_report

router = APIRouter(prefix="/api/cve", tags=["cve"], dependencies=[Depends(require_auth)])


class CveDispatchRequest(BaseModel):
    channel_ids: list[int] | None = None


class CveBatchRequest(BaseModel):
    force: bool = False
    limit: int = Field(default=200, ge=1, le=1000)
    cve_ids: list[str] | None = None
    date_from: str = Field(default="")
    date_to: str = Field(default="")


_VALID_CVE_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"})


@router.get("")
def get_detected_cves(
    response: Response,
    search: str = Query(default=""),
    asset_tag: str = Query(default=""),
    asset_impacted_only: bool = Query(default=False),
    severity: str = Query(default=""),
    triage: str = Query(default=""),
    hide_resolved: bool = Query(default=False),
    sort: str = Query(default="latest", pattern="^(latest|cvss_desc|cvss_asc|unresolved_desc)$"),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[dict[str, Any]]:
    sev_clean = severity.strip().upper()
    if sev_clean and sev_clean not in _VALID_CVE_SEVERITIES:
        raise HTTPException(status_code=400, detail=f"유효하지 않은 심각도 필터입니다: {severity}")

    tri_clean = triage.strip().lower()
    if tri_clean and tri_clean not in {"unresolved", "resolved"} and tri_clean not in TRIAGE_VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"유효하지 않은 조치 상태 필터입니다: {triage}")

    items, total = list_detected_cves(
        limit=limit,
        search=search,
        asset_tag=asset_tag,
        asset_impacted_only=asset_impacted_only,
        severity=sev_clean,
        triage=tri_clean,
        hide_resolved=hide_resolved,
        sort=sort,
        offset=offset,
        return_total=True,
    )
    response.headers["X-Total-Count"] = str(total)
    return items


@router.get("/batch/status")
def get_batch_status() -> dict[str, Any]:
    return cve_batch_manager.get_status()


@router.post("/batch/cvss")
async def start_batch_cvss(
    request: Request,
    body: CveBatchRequest | None = None,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    req = body or CveBatchRequest()
    try:
        res = cve_batch_manager.start(
            mode="cvss",
            force=req.force,
            limit=req.limit,
            cve_ids=req.cve_ids,
            date_from=req.date_from,
            date_to=req.date_to,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    record_audit_log(
        action="cve.batch_cvss",
        resource_type="cve",
        resource_name="CVE CVSS 일괄 조회",
        user_ctx=user_ctx,
        request=request,
        details={"force": req.force, "limit": req.limit, "date_from": req.date_from, "date_to": req.date_to},
    )
    return res


@router.post("/batch/summarize")
async def start_batch_summarize(
    request: Request,
    body: CveBatchRequest | None = None,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    req = body or CveBatchRequest()
    try:
        res = cve_batch_manager.start(
            mode="summarize",
            force=req.force,
            limit=req.limit,
            cve_ids=req.cve_ids,
            date_from=req.date_from,
            date_to=req.date_to,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    record_audit_log(
        action="cve.batch_summarize",
        resource_type="cve",
        resource_name="CVE 요약 일괄 생성",
        user_ctx=user_ctx,
        request=request,
        details={"force": req.force, "limit": req.limit, "date_from": req.date_from, "date_to": req.date_to},
    )
    return res


@router.post("/batch/cancel")
def cancel_batch_job(
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    res = cve_batch_manager.cancel()
    record_audit_log(
        action="cve.batch_cancel",
        resource_type="cve",
        resource_name="CVE 일괄 작업 중지",
        user_ctx=user_ctx,
        request=request,
    )
    return res


@router.get("/{cve_id}")
async def get_cve_detail(cve_id: str, refresh: bool = Query(default=False)) -> dict[str, Any]:
    try:
        return await lookup_and_summarize_cve(cve_id, refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/{cve_id}/dispatch")
async def share_cve_to_channels(
    cve_id: str,
    request: Request,
    body: CveDispatchRequest | None = None,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    try:
        cve_data = await lookup_and_summarize_cve(cve_id, refresh=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    channel_ids = body.channel_ids if body else None
    results = await dispatch_cve_report(cve_data, channel_ids=channel_ids)
    record_audit_log(
        action="cve.dispatch",
        resource_type="cve",
        resource_id=cve_data["cve_id"],
        resource_name=cve_data["cve_id"],
        user_ctx=user_ctx,
        request=request,
        details={
            "sent": sum(1 for r in results if r.get("status") == "sent"),
            "failed": sum(1 for r in results if r.get("status") == "failed"),
        },
    )
    return {"ok": True, "cve_id": cve_data["cve_id"], "results": results}
