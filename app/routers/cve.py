from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.security import require_auth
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


@router.get("")
def get_detected_cves(
    search: str = Query(default=""),
    asset_tag: str = Query(default=""),
    asset_impacted_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    return list_detected_cves(
        limit=limit,
        search=search,
        asset_tag=asset_tag,
        asset_impacted_only=asset_impacted_only,
    )


@router.get("/batch/status")
def get_batch_status() -> dict[str, Any]:
    return cve_batch_manager.get_status()


@router.post("/batch/cvss")
async def start_batch_cvss(body: CveBatchRequest | None = None) -> dict[str, Any]:
    req = body or CveBatchRequest()
    try:
        return cve_batch_manager.start(
            mode="cvss",
            force=req.force,
            limit=req.limit,
            cve_ids=req.cve_ids,
            date_from=req.date_from,
            date_to=req.date_to,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/batch/summarize")
async def start_batch_summarize(body: CveBatchRequest | None = None) -> dict[str, Any]:
    req = body or CveBatchRequest()
    try:
        return cve_batch_manager.start(
            mode="summarize",
            force=req.force,
            limit=req.limit,
            cve_ids=req.cve_ids,
            date_from=req.date_from,
            date_to=req.date_to,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/batch/cancel")
def cancel_batch_job() -> dict[str, Any]:
    return cve_batch_manager.cancel()


@router.get("/{cve_id}")
async def get_cve_detail(cve_id: str, refresh: bool = Query(default=False)) -> dict[str, Any]:
    try:
        return await lookup_and_summarize_cve(cve_id, refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/{cve_id}/dispatch")
async def share_cve_to_channels(cve_id: str, body: CveDispatchRequest | None = None) -> dict[str, Any]:
    try:
        cve_data = await lookup_and_summarize_cve(cve_id, refresh=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    channel_ids = body.channel_ids if body else None
    results = await dispatch_cve_report(cve_data, channel_ids=channel_ids)
    return {"ok": True, "cve_id": cve_data["cve_id"], "results": results}
