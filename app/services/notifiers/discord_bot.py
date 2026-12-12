from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Awaitable, Callable
from urllib.parse import quote
from weakref import WeakKeyDictionary

import httpx

from app.database import db
from app.network_policy import safe_async_request
from app.security import decrypt_secret_safe, redact_sensitive_urls, sanitize_http_url
from app.services.activity_logger import record_bot_command_log
from app.services.asset_matcher import format_asset_impact_report, format_asset_impact_summary
from app.services.bot_access import check_or_register_bot_user
from app.services.command_handler import extract_bot_command_name, handle_bot_command
from app.services.delivery_policy import build_retry_schedule, parse_retry_after_header
from app.services.message_templates import (
    render_custom_article_message,
    render_custom_cve_message,
    resolve_article_context_deep_url,
    resolve_article_feed_url,
    resolve_cve_deep_url,
    resolve_effective_template,
)

logger = logging.getLogger(__name__)

_LOOP_WEBHOOK_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Lock]] = WeakKeyDictionary()
_WEBHOOK_LAST_SENT: dict[str, float] = {}


def _get_webhook_lock(url_key: str) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    locks = _LOOP_WEBHOOK_LOCKS.setdefault(loop, {})
    lock = locks.get(url_key)
    if lock is None:
        lock = asyncio.Lock()
        locks[url_key] = lock
    return lock


def _resolve_article_deep_url(article: dict[str, Any], public_base_url: str | None = None) -> str:
    return resolve_article_context_deep_url(article, public_base_url)


def _resolve_cve_deep_url(raw_cve_id: str, public_base_url: str | None = None) -> str:
    return resolve_cve_deep_url(raw_cve_id, public_base_url)


def build_discord_article_payload(
    article: dict[str, Any],
    *,
    public_base_url: str | None = None,
    channel: dict[str, Any] | None = None,
    template_override: str | None = None,
) -> dict[str, Any]:
    """Build a Discord Webhook Embed JSON payload for a security advisory."""
    branding = db.get_branding()
    brand_name = branding["brand_name"]
    bot_name = branding["effective_bot_name"]

    urgent = bool(article.get("is_urgent"))
    assets = article.get("affected_assets") or []
    asset_report = format_asset_impact_report(assets)

    if assets:
        color = 0xDC2626  # Red - direct asset impact
    elif urgent:
        color = 0xEA580C  # Orange-red - urgent
    elif "취약점" in (article.get("feed_name") or "") or article.get("cve_ids"):
        color = 0xF59E0B  # Amber - vulnerability
    else:
        color = 0x3B82F6  # Blue - general notice

    title_prefix = "🚨 [긴급] " if urgent else "🛡️ "

    custom_tpl = resolve_effective_template("article", channel=channel, override_template=template_override)
    if custom_tpl:
        rendered_desc = render_custom_article_message(
            article,
            custom_tpl,
            platform="discord",
            public_base_url=public_base_url,
            branding=branding,
        )
        embed = {
            "title": f"{title_prefix}{article.get('title', '')}"[:256],
            "url": sanitize_http_url(article.get("link")) or None,
            "description": rendered_desc[:3900] or "원문 링크를 통해 상세 내용을 확인하세요.",
            "color": color,
            "footer": {"text": f"{brand_name} · 보호나라 / KNVD / KISA 보안 알림"},
        }
        return {
            "username": bot_name,
            "embeds": [embed],
        }

    summary = (article.get("ai_summary") or article.get("raw_summary") or "").strip()
    if len(summary) > 1500:
        summary = summary[:1499].rstrip() + "…"

    fields: list[dict[str, Any]] = [
        {"name": "출처", "value": article.get("feed_name") or article.get("source_group") or "KISA", "inline": True},
        {"name": "게시일", "value": (article.get("published_at") or "")[:16].replace("T", " "), "inline": True},
    ]
    enriched = article.get("enriched_cves") or []
    if enriched:
        cve_lines = [
            f"`{c['cve_id']}` (CVSS {c['cvss_score']:.1f} {c.get('cvss_severity', '')})"
            if isinstance(c.get("cvss_score"), (int, float))
            else f"`{c['cve_id']}`"
            for c in enriched[:5]
        ]
        fields.append({"name": "관련 CVE (CVSS)", "value": ", ".join(cve_lines)[:1000], "inline": False})
    elif article.get("cve_ids"):
        fields.append({"name": "관련 CVE", "value": f"`{article['cve_ids'][:200]}`", "inline": False})

    if asset_report:
        fields.append({"name": "🎯 영향 받는 내 자산 및 조치 권고", "value": asset_report[:1024], "inline": False})
    if article.get("matched_keywords"):
        fields.append({"name": "매칭 키워드", "value": article["matched_keywords"][:200], "inline": True})

    feed_url = resolve_article_feed_url(article, public_base_url)
    deep_url = _resolve_article_deep_url(article, public_base_url)
    dash_links: list[str] = []
    if feed_url:
        dash_links.append(f"[📰 보안 피드에서 보기]({feed_url})")
    if deep_url and deep_url != feed_url:
        dash_links.append(f"[📊 상세 / 자산 영향 보기]({deep_url})")
    if dash_links:
        fields.append({"name": f"📊 {brand_name} 대시보드", "value": " · ".join(dash_links), "inline": False})

    embed = {
        "title": f"{title_prefix}{article.get('title', '')}"[:256],
        "url": sanitize_http_url(article.get("link")) or None,
        "description": summary or "원문 링크를 통해 상세 내용을 확인하세요.",
        "color": color,
        "fields": fields,
        "footer": {"text": f"{brand_name} · 보호나라 / KNVD / KISA 보안 알림"},
    }
    return {
        "username": bot_name,
        "embeds": [embed],
    }


def build_discord_cve_payload(
    cve_data: dict[str, Any],
    *,
    public_base_url: str | None = None,
    channel: dict[str, Any] | None = None,
    template_override: str | None = None,
) -> dict[str, Any]:
    branding = db.get_branding()
    brand_name = branding["brand_name"]
    bot_name = branding["effective_bot_name"]

    cve_id = cve_data.get("cve_id", "")
    score = cve_data.get("cvss_score")
    sev = (cve_data.get("cvss_severity") or "UNKNOWN").upper()
    color_map = {"CRITICAL": 0xDC2626, "HIGH": 0xEA580C, "MEDIUM": 0xF59E0B, "LOW": 0x3B82F6}
    color = color_map.get(sev, 0x6366F1)

    asset_report = format_asset_impact_report(cve_data.get("affected_assets") or [])
    related = cve_data.get("related_articles") or []
    nvd_url = sanitize_http_url(cve_data.get("nvd_url")) or f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    first_link = sanitize_http_url(related[0].get("link")) if related else ""
    primary_url = first_link or nvd_url

    custom_tpl = resolve_effective_template("cve", channel=channel, override_template=template_override)
    if custom_tpl:
        rendered_desc = render_custom_cve_message(
            cve_data,
            custom_tpl,
            platform="discord",
            public_base_url=public_base_url,
            branding=branding,
        )
        embed = {
            "title": f"🔍 [CVE 요약] {cve_id}",
            "url": primary_url,
            "description": rendered_desc[:3900],
            "color": color,
            "footer": {"text": f"{brand_name} · CVE 분석 리포트"},
        }
        return {"username": bot_name, "embeds": [embed]}

    fields: list[dict[str, Any]] = [
        {"name": "CVSS 점수", "value": f"{score:.1f} ({sev})" if isinstance(score, (int, float)) else sev, "inline": True},
        {"name": "데이터 출처", "value": cve_data.get("source") or "NVD", "inline": True},
    ]
    if cve_data.get("cwe_ids"):
        fields.append({"name": "CWE", "value": cve_data["cwe_ids"][:200], "inline": True})
    if asset_report:
        fields.append({"name": "🎯 영향 받는 내 자산 및 조치 권고", "value": asset_report[:1024], "inline": False})

    if related:
        kor_lines: list[str] = []
        for a in related[:5]:
            src = a.get("source_group") or a.get("feed_name") or "국내공지"
            title = a.get("title") or ""
            link = sanitize_http_url(a.get("link"))
            dt = (a.get("published_at") or "")[:10]
            if link:
                kor_lines.append(f"▶ **[{src}]** [{title}]({link}) `{dt}`")
            else:
                kor_lines.append(f"▶ **[{src}]** {title} `{dt}`")
        fields.append(
            {
                "name": "📌 국내 보호나라 · KISA 공지 (바로가기)",
                "value": "\n".join(kor_lines)[:1024],
                "inline": False,
            }
        )

    fields.append({"name": "🌐 NVD 영문 원문", "value": f"[{cve_id} NVD 상세 보기]({nvd_url})", "inline": False})

    deep_url = _resolve_cve_deep_url(cve_id, public_base_url)
    if deep_url:
        fields.append({"name": f"📊 {brand_name} 대시보드", "value": f"[상세 / 자산 영향 보기]({deep_url})", "inline": False})

    embed = {
        "title": f"🔍 [CVE 요약] {cve_id}",
        "url": primary_url,
        "description": (cve_data.get("ai_summary") or cve_data.get("description") or "")[:1800],
        "color": color,
        "fields": fields,
        "footer": {"text": f"{brand_name} · CVE 분석 리포트"},
    }
    return {"username": bot_name, "embeds": [embed]}


async def send_discord_webhook(
    webhook_url: str,
    payload: dict[str, Any],
    *,
    send_interval_sec: float = 0.0,
    retry_delay_sec: float = 2.0,
    max_retries: int = 0,
) -> None:
    url = (webhook_url or "").strip()
    if not url:
        raise ValueError("Discord Webhook URL을 입력해야 합니다.")

    min_interval = max(0.0, float(send_interval_sec or 0.0))
    retry_delays = build_retry_schedule(retry_delay_sec, max_retries)
    lock = _get_webhook_lock(url)

    async with lock:
        max_attempts = 1 + len(retry_delays)
        async with httpx.AsyncClient(timeout=15.0) as client:
            for attempt in range(max_attempts):
                if min_interval > 0:
                    last_sent = _WEBHOOK_LAST_SENT.get(url)
                    if last_sent is not None:
                        wait_sec = min_interval - (time.monotonic() - last_sent)
                        if wait_sec > 0:
                            await asyncio.sleep(wait_sec)

                try:
                    resp = await safe_async_request("POST", url, client=client, json_body=payload)
                except httpx.RequestError as exc:
                    _WEBHOOK_LAST_SENT[url] = time.monotonic()
                    safe_exc = redact_sensitive_urls(str(exc))
                    if attempt < len(retry_delays):
                        delay = retry_delays[attempt]
                        logger.warning(
                            "Discord Webhook network error (%s); retrying (%d/%d) in %.1fs",
                            safe_exc,
                            attempt + 1,
                            len(retry_delays),
                            delay,
                        )
                        await asyncio.sleep(delay)
                        continue
                    raise RuntimeError(f"Discord Webhook 연결 오류: {safe_exc}") from exc

                _WEBHOOK_LAST_SENT[url] = time.monotonic()
                if resp.status_code in {200, 204}:
                    return

                if (resp.status_code == 429 or 500 <= resp.status_code < 600) and attempt < len(retry_delays):
                    retry_after = parse_retry_after_header(resp.headers.get("Retry-After"))
                    try:
                        body = resp.json()
                    except ValueError:
                        body = {}
                    if isinstance(body, dict) and body.get("retry_after") is not None:
                        try:
                            retry_after = max(retry_after or 0.0, float(body["retry_after"]))
                        except (TypeError, ValueError):
                            pass
                    delay = max(retry_delays[attempt], retry_after or 0.0)
                    logger.warning(
                        "Discord Webhook HTTP %d; retrying (%d/%d) in %.1fs",
                        resp.status_code,
                        attempt + 1,
                        len(retry_delays),
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue

                raise RuntimeError(
                    f"Discord Webhook 전송 실패 (HTTP {resp.status_code}): {redact_sensitive_urls(resp.text[:200])}"
                )


def _resolve_discord_channel_id(token: str) -> int:
    clean_tok = (token or "").strip()
    if not clean_tok:
        return 0
    matched: list[int] = []
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT id, config_json FROM channels WHERE platform = 'discord' AND enabled = 1 ORDER BY id ASC"
        ).fetchall()
    for row in rows:
        cfg = db.parse_json_field(row["config_json"], {})
        if decrypt_secret_safe(cfg.get("bot_token")).strip() == clean_tok:
            matched.append(int(row["id"]))
    return matched[0] if len(matched) == 1 else 0


async def handle_discord_message(
    message: Any,
    bot_user: Any = None,
    send_fn: Callable[[str], Awaitable[Any]] | None = None,
    *,
    channel_id: int = 0,
) -> None:
    """Handle an interactive Discord message enforcing the bot_users whitelist."""
    author = getattr(message, "author", None)
    if bot_user is not None and author == bot_user:
        return
    content = (getattr(message, "content", None) or "").strip()
    if not content:
        return
    if not (content.startswith(("!", "/")) or content.upper().startswith("CVE-")):
        return

    started = time.perf_counter()
    uid = str(getattr(author, "id", "") or "").strip()
    username = str(getattr(author, "name", "") or "").strip()
    display_name = str(
        getattr(author, "display_name", "") or getattr(author, "global_name", "") or ""
    ).strip()
    channel = getattr(message, "channel", None)
    channel_ref = str(getattr(channel, "name", "") or getattr(channel, "id", "") or channel or "").strip()
    sender_label = str(author or username or uid)
    cmd_name = extract_bot_command_name(content)
    reply_sender = send_fn if send_fn is not None else channel.send

    allowed, access_status, notice = check_or_register_bot_user(
        "discord",
        uid,
        username=username,
        display_name=display_name,
        channel_ref=channel_ref,
        command=cmd_name,
        channel_id=channel_id,
    )
    if not allowed:
        record_bot_command_log(
            platform="discord",
            channel_ref=channel_ref,
            sender=sender_label,
            command=cmd_name,
            raw_text=content,
            status="rejected",
            duration_ms=int((time.perf_counter() - started) * 1000),
            error_message=f"bot_access:{access_status}",
        )
        if notice is not None:
            await reply_sender(notice[:1990])
        return

    try:
        reply = await handle_bot_command(content, fmt="discord")
        await reply_sender(reply[:1990])
        record_bot_command_log(
            platform="discord",
            channel_ref=channel_ref,
            sender=sender_label,
            command=cmd_name,
            raw_text=content,
            status="ok",
            response_preview=reply[:300],
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
    except Exception as cmd_exc:
        record_bot_command_log(
            platform="discord",
            channel_ref=channel_ref,
            sender=sender_label,
            command=cmd_name,
            raw_text=content,
            status="error",
            duration_ms=int((time.perf_counter() - started) * 1000),
            error_message=redact_sensitive_urls(str(cmd_exc))[:400],
        )
        raise


class DiscordBotManager:
    """Optional background manager for interactive Discord bot commands (!latest, !cve, !asset, etc.)."""

    def __init__(self) -> None:
        self._tasks: dict[str, asyncio.Task[Any]] = {}
        self._clients: dict[str, Any] = {}

    async def reload(self) -> None:
        desired_tokens: set[str] = set()
        with db.connection() as conn:
            rows = conn.execute(
                "SELECT id, config_json FROM channels WHERE platform = 'discord' AND enabled = 1"
            ).fetchall()
        for row in rows:
            cfg = db.parse_json_field(row["config_json"], {})
            tok = decrypt_secret_safe(cfg.get("bot_token")).strip()
            if tok and cfg.get("enable_bot", False):
                desired_tokens.add(tok)

        for tok in list(self._tasks.keys()):
            if tok not in desired_tokens:
                await self._stop_token(tok)

        for tok in desired_tokens:
            if tok not in self._tasks or self._tasks[tok].done():
                self._tasks[tok] = asyncio.create_task(self._run_bot(tok))

    async def _stop_token(self, token: str) -> None:
        client = self._clients.pop(token, None)
        if client is not None:
            try:
                await client.close()
            except Exception:
                pass
        task = self._tasks.pop(token, None)
        if task is not None:
            task.cancel()

    async def stop_all(self) -> None:
        for tok in list(self._tasks.keys()):
            await self._stop_token(tok)

    async def _run_bot(self, token: str) -> None:
        try:
            import discord
        except ImportError:
            logger.warning("discord.py not installed; skipping interactive Discord bot")
            return

        intents = discord.Intents.default()
        intents.message_content = True
        client = discord.Client(intents=intents)
        self._clients[token] = client

        @client.event
        async def on_message(message: Any) -> None:
            resolved_ch_id = _resolve_discord_channel_id(token)
            await handle_discord_message(message, client.user, channel_id=resolved_ch_id)

        try:
            logger.info("Starting interactive Discord bot worker")
            await client.start(token)
        except asyncio.CancelledError:
            await client.close()
        except Exception as exc:
            logger.warning("Discord bot stopped with error: %s", redact_sensitive_urls(str(exc)))


discord_bot_manager = DiscordBotManager()
