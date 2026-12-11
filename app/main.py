from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.database import db
from app.routers import articles, assets, auth, channels, cve, feeds, logs, settings as settings_router, webhooks
from app.services.notifiers.discord_bot import discord_bot_manager
from app.services.notifiers.telegram import telegram_poller
from app.services.rss_fetcher import sync_all_enabled_feeds

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"
scheduler: AsyncIOScheduler | None = None
POLL_JOB_ID = "vulnwatch_rss_poll"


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
    scheduler.start()
    await telegram_poller.reload()
    await discord_bot_manager.reload()
    logger.info("VulnWatch started (RSS interval=%dm)", interval)
    try:
        yield
    finally:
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
)

app.include_router(auth.router)
app.include_router(feeds.router)
app.include_router(articles.router)
app.include_router(assets.router)
app.include_router(cve.router)
app.include_router(channels.router)
app.include_router(logs.router)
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


@app.get("/{full_path:path}", include_in_schema=False)
def serve_spa_deeplink(full_path: str) -> FileResponse:
    if full_path.startswith(("api/", "static/")) or full_path in {"api", "static"}:
        raise HTTPException(status_code=404, detail="Not Found")
    return FileResponse(STATIC_DIR / "index.html", headers=NO_CACHE_HEADERS)
