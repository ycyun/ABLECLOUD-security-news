from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any
from urllib.parse import quote
from weakref import WeakKeyDictionary

import httpx

from app.database import db
from app.network_policy import safe_async_request
from app.security import decrypt_secret_safe, escape_html, redact_sensitive_urls, sanitize_http_url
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

TELEGRAM_MAX_MESSAGE_LEN = 4096

_TG_HTML_TOKEN_RE = re.compile(r"<[^>]+>|&[A-Za-z0-9#]+;|.", re.DOTALL)
_TG_OPEN_TAG_RE = re.compile(r"^<\s*([A-Za-z0-9-]+)(?=[\s>/])")
_TG_CLOSE_TAG_RE = re.compile(r"^<\s*/\s*([A-Za-z0-9-]+)")
_TG_VOID_TAGS = frozenset({"br", "hr", "img"})
_TG_TRACKED_TAGS = frozenset({"b", "strong", "i", "em", "u", "ins", "s", "strike", "del", "code", "pre", "a", "blockquote", "tg-spoiler", "span"})

_LOOP_BOT_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Lock]] = WeakKeyDictionary()
_BOT_LAST_SENT: dict[str, float] = {}


def truncate_plain_text(text: str, max_len: int) -> str:
    """Truncate raw plain text cleanly before HTML escaping and tag wrapping."""
    raw = text or ""
    if max_len <= 0:
        return ""
    if len(raw) <= max_len:
        return raw
    if max_len == 1:
        return "…"
    trimmed = raw[: max_len - 1].rstrip()
    return f"{trimmed}…" if trimmed else "…"


def truncate_telegram_html(html_text: str, max_len: int = TELEGRAM_MAX_MESSAGE_LEN) -> str:
    """Truncate Telegram HTML safely without splitting tags/entities or leaving unclosed tags."""
    if not html_text or max_len <= 0:
        return ""
    if len(html_text) <= max_len:
        return html_text
    if max_len == 1:
        return "…"

    out: list[str] = []
    open_tags: list[str] = []
    current_len = 0
    truncated = False

    for match in _TG_HTML_TOKEN_RE.finditer(html_text):
        tok = match.group(0)
        next_tags = list(open_tags)

        if tok.startswith("<") and tok.endswith(">"):
            close_m = _TG_CLOSE_TAG_RE.match(tok)
            if close_m:
                tag_name = close_m.group(1).lower()
                if tag_name in next_tags:
                    idx = len(next_tags) - 1 - next_tags[::-1].index(tag_name)
                    del next_tags[idx:]
            elif not tok.rstrip().endswith("/>"):
                open_m = _TG_OPEN_TAG_RE.match(tok)
                if open_m:
                    tag_name = open_m.group(1).lower()
                    if tag_name not in _TG_VOID_TAGS and tag_name in _TG_TRACKED_TAGS:
                        next_tags.append(tag_name)

        closing_len = sum(len(f"</{t}>") for t in next_tags)
        if current_len + len(tok) + closing_len + 1 > max_len:
            truncated = True
            break

        out.append(tok)
        open_tags = next_tags
        current_len += len(tok)

    if not truncated:
        return html_text

    prefix = "".join(out).rstrip()
    closing_suffix = "".join(f"</{t}>" for t in reversed(open_tags))
    if len(prefix) + 1 + len(closing_suffix) > max_len:
        # Fallback guard in case of unusual whitespace/tag state
        budget = max(0, max_len - 1 - len(closing_suffix))
        prefix = prefix[:budget]
    return f"{prefix}…{closing_suffix}"


def _resolve_article_deep_url(article: dict[str, Any], public_base_url: str | None = None) -> str:
    return resolve_article_context_deep_url(article, public_base_url)


def _resolve_cve_deep_url(raw_cve_id: str, public_base_url: str | None = None) -> str:
    return resolve_cve_deep_url(raw_cve_id, public_base_url)


def _get_bot_lock(bot_key: str) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    locks = _LOOP_BOT_LOCKS.setdefault(loop, {})
    lock = locks.get(bot_key)
    if lock is None:
        lock = asyncio.Lock()
        locks[bot_key] = lock
    return lock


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


def build_telegram_article_html(
    article: dict[str, Any],
    *,
    public_base_url: str | None = None,
    channel: dict[str, Any] | None = None,
    template_override: str | None = None,
) -> str:
    """Format a security advisory as safe Telegram HTML."""
    branding = db.get_branding()
    brand_name = branding["brand_name"]
    custom_tpl = resolve_effective_template("article", channel=channel, override_template=template_override)
    if custom_tpl:
        rendered = render_custom_article_message(
            article,
            custom_tpl,
            platform="telegram",
            public_base_url=public_base_url,
            branding=branding,
        )
        return truncate_telegram_html(rendered, TELEGRAM_MAX_MESSAGE_LEN)

    urgent = bool(article.get("is_urgent"))
    assets = article.get("affected_assets") or []
    asset_report = format_asset_impact_report(assets)

    header_icon = "🚨 [긴급]" if urgent else "🛡️"
    src = escape_html(article.get("source_group") or article.get("feed_name") or "보안 공지")
    title = escape_html(article.get("title") or "")
    link = escape_html(sanitize_http_url(article.get("link")))
    pub = escape_html((article.get("published_at") or "")[:16].replace("T", " "))
    feed_url = resolve_article_feed_url(article, public_base_url)
    deep_url = _resolve_article_deep_url(article, public_base_url)

    header_line = f"{header_icon} <b>[{src}] {title}</b>"
    cve_badges = _format_enriched_cve_badges(article)
    cve_line = f"\n🔖 <b>CVE:</b> <code>{escape_html(cve_badges)}</code>" if cve_badges else ""

    footer_lines = [f"\n📅 {pub}"]
    if link:
        footer_lines.append(f"🔗 <a href=\"{link}\">국내 공지 원문 보기</a>")
    if feed_url:
        footer_lines.append(f"📰 <a href=\"{escape_html(feed_url)}\">{escape_html(brand_name)} 보안 피드에서 보기</a>")
    if deep_url and deep_url != feed_url:
        footer_lines.append(f"📊 <a href=\"{escape_html(deep_url)}\">{escape_html(brand_name)} 대시보드에서 보기</a>")

    fixed_len = len(header_line) + len(cve_line) + sum(len(fl) + 1 for fl in footer_lines)
    section_overhead = (45 if asset_report else 0) + 25
    remaining_budget = max(0, TELEGRAM_MAX_MESSAGE_LEN - fixed_len - section_overhead)

    raw_summary = (article.get("ai_summary") or article.get("raw_summary") or "").strip()
    escaped_asset_len = 0
    if asset_report:
        reserved_summary = min(len(raw_summary), 400) if raw_summary else 0
        asset_budget = max(0, remaining_budget - reserved_summary)
        if asset_budget < len(asset_report):
            asset_report = truncate_plain_text(asset_report, asset_budget)
        escaped_asset_len = len(escape_html(asset_report))

    if raw_summary:
        summary_budget = min(750, max(0, remaining_budget - escaped_asset_len))
        if summary_budget < len(raw_summary):
            raw_summary = truncate_plain_text(raw_summary, summary_budget)

    lines = [header_line]
    if asset_report:
        lines.append(f"\n🎯 <b>영향 받는 내 자산 및 조치 권고</b>\n{escape_html(asset_report)}")
    if cve_line:
        lines.append(cve_line)
    if raw_summary:
        lines.append(f"\n🧠 <b>요약</b>\n{escape_html(raw_summary)}")
    lines.extend(footer_lines)
    return truncate_telegram_html("\n".join(lines), TELEGRAM_MAX_MESSAGE_LEN)


def build_telegram_cve_html(
    cve_data: dict[str, Any],
    *,
    public_base_url: str | None = None,
    channel: dict[str, Any] | None = None,
    template_override: str | None = None,
) -> str:
    branding = db.get_branding()
    brand_name = branding["brand_name"]
    custom_tpl = resolve_effective_template("cve", channel=channel, override_template=template_override)
    if custom_tpl:
        rendered = render_custom_cve_message(
            cve_data,
            custom_tpl,
            platform="telegram",
            public_base_url=public_base_url,
            branding=branding,
        )
        return truncate_telegram_html(rendered, TELEGRAM_MAX_MESSAGE_LEN)

    raw_cve_id = str(cve_data.get("cve_id") or "").strip()
    cve_id = escape_html(raw_cve_id)
    score = cve_data.get("cvss_score")
    sev = escape_html(cve_data.get("cvss_severity") or "UNKNOWN")
    score_txt = f"{score:.1f} ({sev})" if isinstance(score, (int, float)) else sev
    asset_report = format_asset_impact_report(cve_data.get("affected_assets") or [])
    raw_summary = (cve_data.get("ai_summary") or cve_data.get("description") or "").strip()
    raw_nvd_url = sanitize_http_url(cve_data.get("nvd_url")) or f"https://nvd.nist.gov/vuln/detail/{raw_cve_id}"
    nvd_url = escape_html(raw_nvd_url)
    deep_url = _resolve_cve_deep_url(raw_cve_id, public_base_url)
    related = cve_data.get("related_articles") or []

    header_line = f"🔍 <b>[CVE 요약] {cve_id}</b> | CVSS: <b>{escape_html(score_txt)}</b>"
    related_lines: list[str] = []
    if related:
        related_lines.append("\n📌 <b>국내 보호나라·KISA 관련 공지 (바로가기)</b>")
        for a in related[:5]:
            src = escape_html(a.get("source_group") or a.get("feed_name") or "국내공지")
            t = escape_html(a.get("title") or "")
            l = escape_html(sanitize_http_url(a.get("link")))
            dt = escape_html((a.get("published_at") or "")[:10])
            if l:
                related_lines.append(f"▶ [{src}] <a href=\"{l}\"><b>{t}</b></a> ({dt})")
            else:
                related_lines.append(f"▶ [{src}] <b>{t}</b> ({dt})")

    footer_lines = [f"\n🌐 <a href=\"{nvd_url}\">NVD 영문 원문 보기</a>"]
    if deep_url:
        footer_lines.append(f"📊 <a href=\"{escape_html(deep_url)}\">{escape_html(brand_name)}에서 상세/자산 영향 보기</a>")

    fixed_len = (
        len(header_line)
        + sum(len(rl) + 1 for rl in related_lines)
        + sum(len(fl) + 1 for fl in footer_lines)
    )
    section_overhead = (45 if asset_report else 0) + 25
    remaining_budget = max(0, TELEGRAM_MAX_MESSAGE_LEN - fixed_len - section_overhead)

    escaped_asset_len = 0
    if asset_report:
        reserved_summary = min(len(raw_summary), 400) if raw_summary else 0
        asset_budget = max(0, remaining_budget - reserved_summary)
        if asset_budget < len(asset_report):
            asset_report = truncate_plain_text(asset_report, asset_budget)
        escaped_asset_len = len(escape_html(asset_report))

    if raw_summary:
        summary_budget = max(0, remaining_budget - escaped_asset_len)
        if summary_budget < len(raw_summary):
            raw_summary = truncate_plain_text(raw_summary, summary_budget)

    lines = [header_line]
    if asset_report:
        lines.append(f"\n🎯 <b>영향 받는 내 자산 및 조치 권고</b>\n{escape_html(asset_report)}")
    lines.extend(related_lines)
    if raw_summary:
        lines.append(f"\n🧠 <b>요약</b>\n{escape_html(raw_summary)}")
    lines.extend(footer_lines)
    return truncate_telegram_html("\n".join(lines), TELEGRAM_MAX_MESSAGE_LEN)


async def send_telegram_message(
    bot_token: str,
    chat_ids_csv: str,
    html_text: str,
    *,
    send_interval_sec: float = 0.0,
    retry_delay_sec: float = 2.0,
    max_retries: int = 0,
) -> None:
    """Send an HTML message to one or more Telegram chat IDs with optional spacing and retry backoff."""
    token = (bot_token or "").strip()
    chat_ids = [c.strip() for c in (chat_ids_csv or "").replace("\n", ",").split(",") if c.strip()]
    if not token or not chat_ids:
        raise ValueError("Telegram Bot Token과 Chat ID를 모두 입력해야 합니다.")

    min_interval = max(0.0, float(send_interval_sec or 0.0))
    retry_delays = build_retry_schedule(retry_delay_sec, max_retries)
    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    lock = _get_bot_lock(token)
    safe_html_text = truncate_telegram_html(html_text, TELEGRAM_MAX_MESSAGE_LEN)

    async with lock:
        async with httpx.AsyncClient(timeout=15.0) as client:
            for cid in chat_ids:
                max_attempts = 1 + len(retry_delays)
                for attempt in range(max_attempts):
                    if min_interval > 0:
                        last_sent = _BOT_LAST_SENT.get(token)
                        if last_sent is not None:
                            wait_sec = min_interval - (time.monotonic() - last_sent)
                            if wait_sec > 0:
                                await asyncio.sleep(wait_sec)

                    try:
                        resp = await safe_async_request(
                            "POST",
                            api_url,
                            client=client,
                            json_body={
                                "chat_id": cid,
                                "text": safe_html_text,
                                "parse_mode": "HTML",
                                "disable_web_page_preview": True,
                            },
                        )
                    except httpx.RequestError as exc:
                        _BOT_LAST_SENT[token] = time.monotonic()
                        safe_exc = redact_sensitive_urls(str(exc))
                        if attempt < len(retry_delays):
                            delay = retry_delays[attempt]
                            logger.warning(
                                "Telegram network error (chat_id=%s): %s; retrying (%d/%d) in %.1fs",
                                cid,
                                safe_exc,
                                attempt + 1,
                                len(retry_delays),
                                delay,
                            )
                            await asyncio.sleep(delay)
                            continue
                        raise RuntimeError(f"Telegram 연결 오류 (chat_id={cid}): {safe_exc}") from exc

                    _BOT_LAST_SENT[token] = time.monotonic()
                    data = (
                        resp.json()
                        if resp.headers.get("content-type", "").startswith("application/json")
                        else {}
                    )
                    if resp.status_code == 200 and data.get("ok"):
                        break

                    if (resp.status_code == 429 or 500 <= resp.status_code < 600) and attempt < len(retry_delays):
                        retry_after = parse_retry_after_header(resp.headers.get("Retry-After"))
                        params = data.get("parameters") if isinstance(data, dict) else None
                        if isinstance(params, dict) and params.get("retry_after") is not None:
                            try:
                                retry_after = max(retry_after or 0.0, float(params["retry_after"]))
                            except (TypeError, ValueError):
                                pass
                        delay = max(retry_delays[attempt], retry_after or 0.0)
                        logger.warning(
                            "Telegram HTTP %d (chat_id=%s); retrying (%d/%d) in %.1fs",
                            resp.status_code,
                            cid,
                            attempt + 1,
                            len(retry_delays),
                            delay,
                        )
                        await asyncio.sleep(delay)
                        continue

                    desc = redact_sensitive_urls(str(data.get("description") or resp.text[:200]))
                    raise RuntimeError(f"Telegram 전송 실패 (chat_id={cid}): {desc}")


def _resolve_telegram_channel_id(token: str, chat_id: Any) -> int:
    """Resolve the VulnWatch channel_id matching a Telegram bot_token and incoming chat_id."""
    clean_tok = (token or "").strip()
    if not clean_tok:
        return 0
    chat_str = str(chat_id or "").strip()
    matched_ids: list[int] = []
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT id, config_json FROM channels WHERE platform = 'telegram' AND enabled = 1 ORDER BY id ASC"
        ).fetchall()
    for row in rows:
        cfg = db.parse_json_field(row["config_json"], {})
        row_tok = decrypt_secret_safe(cfg.get("bot_token")).strip()
        if row_tok != clean_tok:
            continue
        cid_int = int(row["id"])
        matched_ids.append(cid_int)
        configured_chats = {
            c.strip() for c in str(cfg.get("chat_id") or "").replace("\n", ",").split(",") if c.strip()
        }
        if chat_str and chat_str in configured_chats:
            return cid_int
    if len(matched_ids) == 1:
        return matched_ids[0]
    return 0


async def process_telegram_update(
    upd: dict[str, Any],
    client: Any,
    base_url: str,
    *,
    channel_id: int = 0,
) -> None:
    """Process a single Telegram update enforcing bot_users whitelist before command execution."""
    msg = upd.get("message") or {}
    text = (msg.get("text") or "").strip()
    chat_id = (msg.get("chat") or {}).get("id")
    if not text or chat_id is None:
        return
    if not (text.startswith("/") or text.upper().startswith("CVE-")):
        return

    started = time.perf_counter()
    from_user = msg.get("from") or {}
    uid = str(from_user.get("id") or "").strip()
    username = str(from_user.get("username") or "").strip()
    first_name = str(from_user.get("first_name") or "").strip()
    last_name = str(from_user.get("last_name") or "").strip()
    display_name = " ".join(p for p in (first_name, last_name) if p).strip()
    sender_name = username or display_name or uid
    cmd_name = extract_bot_command_name(text)

    allowed, access_status, notice = check_or_register_bot_user(
        "telegram",
        uid,
        username=username,
        display_name=display_name,
        channel_ref=str(chat_id),
        command=cmd_name,
        channel_id=channel_id,
    )
    if not allowed:
        record_bot_command_log(
            platform="telegram",
            channel_ref=str(chat_id),
            sender=str(sender_name),
            command=cmd_name,
            raw_text=text,
            status="rejected",
            duration_ms=int((time.perf_counter() - started) * 1000),
            error_message=f"bot_access:{access_status}",
        )
        if notice is not None:
            await safe_async_request(
                "POST",
                f"{base_url}/sendMessage",
                client=client,
                json_body={
                    "chat_id": chat_id,
                    "text": truncate_telegram_html(escape_html(notice), TELEGRAM_MAX_MESSAGE_LEN),
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                },
            )
        return

    try:
        reply = await handle_bot_command(text, fmt="telegram")
        safe_reply = truncate_telegram_html(reply, TELEGRAM_MAX_MESSAGE_LEN)
        await safe_async_request(
            "POST",
            f"{base_url}/sendMessage",
            client=client,
            json_body={
                "chat_id": chat_id,
                "text": safe_reply,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
        )
        record_bot_command_log(
            platform="telegram",
            channel_ref=str(chat_id),
            sender=str(sender_name),
            command=cmd_name,
            raw_text=text,
            status="ok",
            response_preview=reply[:300],
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
    except Exception as cmd_exc:
        record_bot_command_log(
            platform="telegram",
            channel_ref=str(chat_id),
            sender=str(sender_name),
            command=cmd_name,
            raw_text=text,
            status="error",
            duration_ms=int((time.perf_counter() - started) * 1000),
            error_message=redact_sensitive_urls(str(cmd_exc))[:400],
        )
        raise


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
            token = decrypt_secret_safe(cfg.get("bot_token")).strip()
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
                        resp = await safe_async_request(
                            "GET",
                            f"{base_url}/getUpdates",
                            client=client,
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
                            incoming_chat = ((upd.get("message") or {}).get("chat") or {}).get("id")
                            resolved_ch_id = _resolve_telegram_channel_id(token, incoming_chat)
                            await process_telegram_update(
                                upd,
                                client,
                                base_url,
                                channel_id=resolved_ch_id,
                            )
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        logger.debug("Telegram polling transient error: %s", redact_sensitive_urls(str(exc)))
                        await asyncio.sleep(5)
        except asyncio.CancelledError:
            logger.info("Stopped Telegram long-polling worker")


telegram_poller = TelegramPollingManager()
