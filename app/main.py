from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import urlparse

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.database import db
from app.network_policy import (
    extract_client_ip,
    is_https_request,
    is_ip_blocked_inbound,
    is_trusted_proxy_peer,
)
from app.routers import (
    ai_profiles,
    articles,
    assets,
    auth,
    bot_users,
    channels,
    cve,
    feeds,
    logs,
    settings as settings_router,
    triage,
    webhooks,
)
from app.services.activity_logger import cleanup_old_logs
from app.services.notifiers.discord_bot import discord_bot_manager
from app.services.notifiers.telegram import telegram_poller
from app.services.rss_fetcher import cancel_background_enrichment, sync_all_enabled_feeds

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"
scheduler: AsyncIOScheduler | None = None
POLL_JOB_ID = "vulnwatch_rss_poll"
RETENTION_JOB_ID = "vulnwatch_log_retention"


async def _scheduled_log_retention() -> None:
    try:
        result = await asyncio.to_thread(cleanup_old_logs)
        if result.get("total_deleted", 0) > 0:
            logger.info("Scheduled log retention cleanup deleted %d record(s): %s", result["total_deleted"], result)
    except Exception as exc:
        logger.exception("Scheduled log retention cleanup error: %s", exc)


async def _scheduled_rss_poll() -> None:
    logger.info("Running scheduled RSS feed sync...")
    try:
        results = await sync_all_enabled_feeds(notify=True, trigger_type="scheduled", actor="scheduler")
        total_new = sum(r.get("new_articles", 0) for r in results)
        total_sent = sum(r.get("dispatched", 0) for r in results)
        logger.info("Scheduled sync finished: %d feeds, %d new, %d alerts sent", len(results), total_new, total_sent)
    except Exception as exc:
        logger.exception("Scheduled RSS sync error: %s", exc)


def reschedule_poll_job(minutes: int) -> None:
    minutes = max(1, min(1440, int(minutes)))
    if scheduler is not None and scheduler.running:
        scheduler.add_job(
            _scheduled_rss_poll,
            trigger="interval",
            minutes=minutes,
            id=POLL_JOB_ID,
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        logger.info("RSS polling interval updated to %d minute(s)", minutes)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    global scheduler
    settings.ensure_data_dir()
    db.init_db()

    interval = int(db.get_setting("poll_interval_minutes", str(settings.poll_interval_minutes)))
    scheduler = AsyncIOScheduler(timezone="Asia/Seoul")
    scheduler.add_job(
        _scheduled_rss_poll,
        trigger="interval",
        minutes=max(1, interval),
        id=POLL_JOB_ID,
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    scheduler.add_job(
        _scheduled_log_retention,
        trigger="interval",
        hours=24,
        id=RETENTION_JOB_ID,
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    scheduler.start()
    await telegram_poller.reload()
    await discord_bot_manager.reload()
    logger.info("VulnWatch started (RSS interval=%dm)", interval)
    try:
        yield
    finally:
        await cancel_background_enrichment()
        await telegram_poller.stop_all()
        await discord_bot_manager.stop_all()
        if scheduler is not None and scheduler.running:
            scheduler.shutdown(wait=False)
        scheduler = None
        logger.info("VulnWatch stopped")


app = FastAPI(
    title="VulnWatch - 보호나라 · KISA 보안 취약점 알림 봇",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.enable_api_docs else None,
    redoc_url="/redoc" if settings.enable_api_docs else None,
    openapi_url="/openapi.json" if settings.enable_api_docs else None,
)

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)
_CSRF_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_SPA_ROUTES = {
    "setup",
    "login",
    "cve",
    "assets",
    "feeds",
    "channels",
    "channels/users",
    "channels/delivery",
    "logs",
    "admin",
    "admin/policy",
    "admin/security",
    "admin/maintenance",
    "settings",
}


@app.middleware("http")
async def security_policy_middleware(request: Request, call_next: Any) -> Response:
    response: Response | None = None
    path = request.url.path

    # 1. Inbound IP Blocklist (excluding /api/health)
    if path != "/api/health":
        client_ip = extract_client_ip(request)
        if is_ip_blocked_inbound(client_ip):
            response = JSONResponse(
                status_code=403,
                content={"detail": "접근이 차단된 IP 대역입니다."},
            )

    # 2. CSRF Protection on state-changing /api/* endpoints (excluding /api/webhooks/*)
    if (
        response is None
        and request.method.upper() in _CSRF_METHODS
        and path.startswith("/api/")
        and not path.startswith("/api/webhooks/")
    ):
        if request.headers.get("x-requested-with") != "VulnWatch":
            response = JSONResponse(
                status_code=403,
                content={"detail": "CSRF 검증 실패: X-Requested-With 헤더가 올바르지 않습니다."},
            )
        else:
            host_hdr = (request.headers.get("host") or "").strip().lower()
            allowed_hosts = {host_hdr} if host_hdr else set()
            if is_trusted_proxy_peer(request):
                xfh = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip().lower()
                if xfh:
                    allowed_hosts.add(xfh)

            origin = (request.headers.get("origin") or "").strip()
            referer = (request.headers.get("referer") or "").strip()
            if origin:
                origin_host = urlparse(origin).netloc.lower()
                if not origin_host or origin_host not in allowed_hosts:
                    response = JSONResponse(
                        status_code=403,
                        content={"detail": "CSRF 검증 실패: 허용되지 않은 Origin입니다."},
                    )
            elif referer:
                referer_host = urlparse(referer).netloc.lower()
                if not referer_host or referer_host not in allowed_hosts:
                    response = JSONResponse(
                        status_code=403,
                        content={"detail": "CSRF 검증 실패: 허용되지 않은 Referer입니다."},
                    )

    # 3. Execute downstream handler
    if response is None:
        response = await call_next(request)

    # 4. Attach HTTP Security Headers to EVERY response (including early 403s)
    response.headers["Content-Security-Policy"] = _CSP_HEADER
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if is_https_request(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


app.include_router(auth.router)
app.include_router(feeds.router)
app.include_router(articles.router)
app.include_router(assets.router)
app.include_router(cve.router)
app.include_router(triage.router)
app.include_router(channels.router)
app.include_router(bot_users.router)
app.include_router(logs.router)
app.include_router(ai_profiles.router)
app.include_router(settings_router.router)
app.include_router(webhooks.router)


@app.get("/api/health", tags=["system"])
def health_check() -> dict[str, Any]:
    return {"status": "ok", "service": "vulnwatch"}


if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


NO_CACHE_HEADERS = {"Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache"}


@app.get("/", include_in_schema=False)
def serve_spa_root() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", headers=NO_CACHE_HEADERS)


@app.get("/favicon.svg", include_in_schema=False)
def serve_favicon() -> FileResponse:
    return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")


@app.get("/{full_path:path}", include_in_schema=False)
def serve_spa_deeplink(full_path: str) -> FileResponse:
    normalized = full_path.strip("/")
    if normalized in _SPA_ROUTES or normalized.startswith("cve/"):
        return FileResponse(STATIC_DIR / "index.html", headers=NO_CACHE_HEADERS)
    raise HTTPException(status_code=404, detail="Not Found")
