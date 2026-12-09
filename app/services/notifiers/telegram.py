from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx

from app.database import db
from app.security import escape_html
from app.services.asset_matcher import format_asset_impact_report, format_asset_impact_summary
from app.services.command_handler import handle_bot_command

logger = logging.getLogger(__name__)


def _format_enriched_cve_badges(article: dict[str, Any]) -> str:
    enriched = article.get("enriched_cves") or []
    if enriched:
        parts = []
        for c in enriched[:5]:
            cid = c.get("cve_id", "")
            score = c.get("cvss_score")
            sev = c.get("cvss_severity") or "UNKNOWN"
            if isinstance(score, (int, float)):
                parts.append(f"{cid} (CVSS {score:.1f} {sev})")
            else:
                parts.append(cid)
        return ", ".join(parts)
    return (article.get("cve_ids") or "").strip()


def build_telegram_article_html(article: dict[str, Any]) -> str:
    """Format a security advisory as safe Telegram HTML."""
    urgent = bool(article.get("is_urgent"))
    assets = article.get("affected_assets") or []
    asset_report = format_asset_impact_report(assets)

    header_icon = "🚨 [긴급]" if urgent else "🛡️"
    src = escape_html(article.get("source_group") or article.get("feed_name") or "보안 공지")
    title = escape_html(article.get("title") or "")
    link = escape_html(article.get("link") or "")
    pub = escape_html((article.get("published_at") or "")[:16].replace("T", " "))

    lines = [f"{header_icon} <b>[{src}] {title}</b>"]
    if asset_report:
        lines.append(f"\n🎯 <b>영향 받는 내 자산 및 조치 권고</b>\n{escape_html(asset_report)}")

    cve_badges = _format_enriched_cve_badges(article)
    if cve_badges:
        lines.append(f"\n🔖 <b>CVE:</b> <code>{escape_html(cve_badges)}</code>")

    summary = (article.get("ai_summary") or article.get("raw_summary") or "").strip()
    if summary:
        if len(summary) > 750:
            summary = summary[:749].rstrip() + "…"
        lines.append(f"\n🧠 <b>요약</b>\n{escape_html(summary)}")

    lines.append(f"\n📅 {pub}")
    if link:
        lines.append(f"🔗 <a href=\"{link}\">국내 공지 원문 보기</a>")
    return "\n".join(lines)


def build_telegram_cve_html(cve_data: dict[str, Any]) -> str:
    cve_id = escape_html(cve_data.get("cve_id") or "")
    score = cve_data.get("cvss_score")
    sev = escape_html(cve_data.get("cvss_severity") or "UNKNOWN")
    score_txt = f"{score:.1f} ({sev})" if isinstance(score, (int, float)) else sev
    asset_report = format_asset_impact_report(cve_data.get("affected_assets") or [])
    summary = escape_html(cve_data.get("ai_summary") or cve_data.get("description") or "")
    nvd_url = escape_html(cve_data.get("nvd_url") or f"https://nvd.nist.gov/vuln/detail/{cve_id}")
    related = cve_data.get("related_articles") or []

    lines = [f"🔍 <b>[CVE 요약] {cve_id}</b> | CVSS: <b>{score_txt}</b>"]
    if asset_report:
        lines.append(f"\n🎯 <b>영향 받는 내 자산 및 조치 권고</b>\n{escape_html(asset_report)}")

    if related:
        lines.append("\n📌 <b>국내 보호나라·KISA 관련 공지 (바로가기)</b>")
        for a in related[:5]:
            src = escape_html(a.get("source_group") or a.get("feed_name") or "국내공지")
            t = escape_html(a.get("title") or "")
            l = escape_html(a.get("link") or "")
            dt = escape_html((a.get("published_at") or "")[:10])
            if l:
                lines.append(f"▶ [{src}] <a href=\"{l}\"><b>{t}</b></a> ({dt})")
            else:
                lines.append(f"▶ [{src}] <b>{t}</b> ({dt})")

    if summary:
        lines.append(f"\n🧠 <b>요약</b>\n{summary}")

    lines.append(f"\n🌐 <a href=\"{nvd_url}\">NVD 영문 원문 보기</a>")
    return "\n".join(lines)


async def send_telegram_message(bot_token: str, chat_ids_csv: str, html_text: str) -> None:
    """Send an HTML message to one or more Telegram chat IDs."""
    token = (bot_token or "").strip()
    chat_ids = [c.strip() for c in (chat_ids_csv or "").replace("\n", ",").split(",") if c.strip()]
    if not token or not chat_ids:
        raise ValueError("Telegram Bot Token과 Chat ID를 모두 입력해야 합니다.")

    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    async with httpx.AsyncClient(timeout=15.0) as client:
        for cid in chat_ids:
            resp = await client.post(
                api_url,
                json={
                    "chat_id": cid,
                    "text": html_text[:4096],
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                },
            )
            data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
            if resp.status_code != 200 or not data.get("ok"):
                desc = data.get("description") or resp.text[:200]
                raise RuntimeError(f"Telegram 전송 실패 (chat_id={cid}): {desc}")


class TelegramPollingManager:
    """Background manager that runs async getUpdates long-polling for enabled Telegram bots."""

    def __init__(self) -> None:
        self._tasks: dict[str, asyncio.Task[Any]] = {}
        self._stop_event: asyncio.Event | None = None

    async def reload(self) -> None:
        """Synchronize running pollers with enabled Telegram channels that have polling enabled."""
        if self._stop_event is None or self._stop_event.is_set():
            self._stop_event = asyncio.Event()
        desired_tokens: set[str] = set()
        with db.connection() as conn:
            rows = conn.execute(
                "SELECT id, config_json FROM channels WHERE platform = 'telegram' AND enabled = 1"
            ).fetchall()
        for row in rows:
            cfg = db.parse_json_field(row["config_json"], {})
            token = (cfg.get("bot_token") or "").strip()
            if token and cfg.get("enable_polling", True):
                desired_tokens.add(token)

        # Cancel removed pollers
        for tok in list(self._tasks.keys()):
            if tok not in desired_tokens:
                task = self._tasks.pop(tok)
                task.cancel()

        # Start new pollers
        for tok in desired_tokens:
            if tok not in self._tasks or self._tasks[tok].done():
                self._tasks[tok] = asyncio.create_task(self._poll_loop(tok))

    async def stop_all(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        for task in self._tasks.values():
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        self._tasks.clear()
        self._stop_event = None

    async def _poll_loop(self, token: str) -> None:
        offset = 0
        base_url = f"https://api.telegram.org/bot{token}"
        logger.info("Starting Telegram long-polling worker")
        try:
            async with httpx.AsyncClient(timeout=35.0) as client:
                while self._stop_event is not None and not self._stop_event.is_set():
                    try:
                        resp = await client.get(
                            f"{base_url}/getUpdates",
                            params={"offset": offset, "timeout": 20, "allowed_updates": json.dumps(["message"])},
                        )
                        if resp.status_code != 200:
                            await asyncio.sleep(5)
                            continue
                        payload = resp.json()
                        if not payload.get("ok"):
                            await asyncio.sleep(5)
                            continue
                        for upd in payload.get("result", []):
                            offset = max(offset, int(upd.get("update_id", 0)) + 1)
                            msg = upd.get("message") or {}
                            text = (msg.get("text") or "").strip()
                            chat_id = (msg.get("chat") or {}).get("id")
                            if not text or chat_id is None:
                                continue
                            if text.startswith("/") or text.upper().startswith("CVE-"):
                                reply = await handle_bot_command(text, fmt="telegram")
                                await client.post(
                                    f"{base_url}/sendMessage",
                                    json={
                                        "chat_id": chat_id,
                                        "text": reply[:4096],
                                        "parse_mode": "HTML",
                                        "disable_web_page_preview": True,
                                    },
                                )
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        logger.debug("Telegram polling transient error: %s", exc)
                        await asyncio.sleep(5)
        except asyncio.CancelledError:
            logger.info("Stopped Telegram long-polling worker")


telegram_poller = TelegramPollingManager()
