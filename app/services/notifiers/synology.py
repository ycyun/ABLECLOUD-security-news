from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit
from weakref import WeakKeyDictionary

import httpx

from app.database import db
from app.network_policy import safe_async_request
from app.security import redact_sensitive_urls, sanitize_http_url
from app.services.asset_matcher import format_asset_impact_report, format_asset_impact_summary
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

# Synology Chat enforces a ~1 req/sec rate limit (code 411: "create post too fast") per host.
SYNOLOGY_MIN_INTERVAL_SEC = 2.5
SYNOLOGY_RETRY_DELAYS = (3.0, 6.0, 9.0)

_LOOP_HOST_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Lock]] = WeakKeyDictionary()
_HOST_LAST_SENT: dict[str, float] = {}


def _get_host_key(url: str) -> str:
    parsed = urlsplit(url)
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}" if parsed.netloc else url


def _get_host_lock(host_key: str) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    locks = _LOOP_HOST_LOCKS.setdefault(loop, {})
    lock = locks.get(host_key)
    if lock is None:
        lock = asyncio.Lock()
        locks[host_key] = lock
    return lock


def _is_synology_rate_limit_error(err: Any) -> bool:
    if isinstance(err, dict):
        if str(err.get("code")) == "411":
            return True
        msg = str(err.get("errors") or err.get("message") or "").lower()
        return "too fast" in msg or "rate" in msg
    return "411" in str(err) or "too fast" in str(err).lower()


def _format_local_pub(iso_str: str | None) -> str:
    raw = (iso_str or "").strip()
    if not raw:
        return ""
    try:
        normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone().strftime("%Y-%m-%d %H:%M")
    except Exception:
        return raw[:16].replace("T", " ")


def _resolve_article_deep_url(article: dict[str, Any], public_base_url: str | None = None) -> str:
    return resolve_article_context_deep_url(article, public_base_url)


def _resolve_cve_deep_url(raw_cve_id: str, public_base_url: str | None = None) -> str:
    return resolve_cve_deep_url(raw_cve_id, public_base_url)


def build_synology_article_text(
    article: dict[str, Any],
    *,
    public_base_url: str | None = None,
    channel: dict[str, Any] | None = None,
    template_override: str | None = None,
) -> str:
    """Format a security advisory for Synology Chat Incoming Webhook."""
    branding = db.get_branding()
    brand_name = branding["brand_name"]
    custom_tpl = resolve_effective_template("article", channel=channel, override_template=template_override)
    if custom_tpl:
        return render_custom_article_message(
            article,
            custom_tpl,
            platform="synology",
            public_base_url=public_base_url,
            branding=branding,
        )

    urgent = bool(article.get("is_urgent"))
    assets = article.get("affected_assets") or []
    asset_report = format_asset_impact_report(assets)

    prefix = "🚨 [긴급]" if urgent else "🛡️"
    src = article.get("source_group") or article.get("feed_name") or "보안 공지"
    title = article.get("title") or ""
    link = sanitize_http_url(article.get("link"))
    pub = _format_local_pub(article.get("published_at"))

    lines = [f"{prefix} [{src}] {title}"]
    if asset_report:
        lines.append(f"\n🎯 [영향 받는 내 자산 및 조치 권고]\n{asset_report}")

    enriched = article.get("enriched_cves") or []
    if enriched:
        cve_parts = [
            f"{c['cve_id']} (CVSS {c['cvss_score']:.1f} {c.get('cvss_severity', '')})"
            if isinstance(c.get("cvss_score"), (int, float))
            else c["cve_id"]
            for c in enriched[:5]
        ]
        lines.append(f"\n🔖 CVE: {', '.join(cve_parts)}")
    elif article.get("cve_ids"):
        lines.append(f"🔖 CVE: {article['cve_ids']}")

    summary = (article.get("ai_summary") or article.get("raw_summary") or "").strip()
    if summary:
        if len(summary) > 750:
            summary = summary[:749].rstrip() + "…"
        lines.append(f"\n🧠 요약\n{summary}")

    lines.append(f"\n📅 {pub}")
    if link:
        lines.append(f"🔗 <{link}|원문 공지 보기>")
    feed_url = resolve_article_feed_url(article, public_base_url)
    deep_url = _resolve_article_deep_url(article, public_base_url)
    if feed_url:
        lines.append(f"📰 <{feed_url}|{brand_name} 보안 피드에서 보기>")
    if deep_url and deep_url != feed_url:
        lines.append(f"📊 <{deep_url}|{brand_name} 대시보드에서 보기>")
    return "\n".join(lines)


def build_synology_cve_text(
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
        return render_custom_cve_message(
            cve_data,
            custom_tpl,
            platform="synology",
            public_base_url=public_base_url,
            branding=branding,
        )

    cve_id = cve_data.get("cve_id") or ""
    score = cve_data.get("cvss_score")
    sev = cve_data.get("cvss_severity") or "UNKNOWN"
    score_txt = f"{score:.1f} ({sev})" if isinstance(score, (int, float)) else sev
    asset_report = format_asset_impact_report(cve_data.get("affected_assets") or [])
    summary = (cve_data.get("ai_summary") or cve_data.get("description") or "").strip()
    nvd_url = sanitize_http_url(cve_data.get("nvd_url")) or f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    related = cve_data.get("related_articles") or []

    lines = [f"🔍 [CVE 요약] {cve_id} | CVSS: {score_txt}"]
    if asset_report:
        lines.append(f"\n🎯 [영향 받는 내 자산 및 조치 권고]\n{asset_report}")

    if related:
        lines.append("\n📌 [국내 보호나라·KISA 공지 바로가기]")
        for a in related[:5]:
            src = a.get("source_group") or a.get("feed_name") or "국내공지"
            title = a.get("title") or ""
            link = sanitize_http_url(a.get("link"))
            dt = (a.get("published_at") or "")[:10]
            if link:
                lines.append(f"▶ [{src}] <{link}|{title}> ({dt})")
            else:
                lines.append(f"▶ [{src}] {title} ({dt})")

    if summary:
        lines.append(f"\n🧠 요약\n{summary}")

    lines.append(f"\n🌐 NVD 원문: <{nvd_url}|NVD 상세 보기>")
    deep_url = _resolve_cve_deep_url(cve_id, public_base_url)
    if deep_url:
        lines.append(f"📊 <{deep_url}|{brand_name}에서 상세/자산 영향 보기>")
    return "\n".join(lines)


async def send_synology_webhook(
    webhook_url: str,
    text: str,
    verify_ssl: bool = False,
    *,
    send_interval_sec: float | None = None,
    retry_delay_sec: float | None = None,
    max_retries: int | None = None,
) -> None:
    """Send a message to Synology Chat Incoming Webhook as form-urlencoded `payload=<JSON>`.

    Serializes requests per Synology host with a minimum interval and retries automatically
    on Synology Chat rate-limit error `code: 411 ("create post too fast")`, HTTP 429/5xx,
    or transient network errors according to the resolved channel delivery policy.
    """
    url = (webhook_url or "").strip()
    if not url:
        raise ValueError("Synology Chat Incoming Webhook URL을 입력해야 합니다.")

    min_interval = SYNOLOGY_MIN_INTERVAL_SEC if send_interval_sec is None else max(0.0, float(send_interval_sec))
    if retry_delay_sec is None and max_retries is None:
        retry_delays = SYNOLOGY_RETRY_DELAYS
    else:
        retries = len(SYNOLOGY_RETRY_DELAYS) if max_retries is None else max(0, int(max_retries))
        base_delay = (
            (SYNOLOGY_RETRY_DELAYS[0] if SYNOLOGY_RETRY_DELAYS else 3.0)
            if retry_delay_sec is None
            else float(retry_delay_sec)
        )
        retry_delays = build_retry_schedule(base_delay, retries)

    payload_json = json.dumps({"text": text[:4000]}, ensure_ascii=False)
    host_key = _get_host_key(url)
    lock = _get_host_lock(host_key)

    async with lock:
        max_attempts = 1 + len(retry_delays)
        for attempt in range(max_attempts):
            if min_interval > 0:
                last_sent = _HOST_LAST_SENT.get(host_key)
                if last_sent is not None:
                    wait_sec = min_interval - (time.monotonic() - last_sent)
                    if wait_sec > 0:
                        await asyncio.sleep(wait_sec)

            try:
                resp = await safe_async_request(
                    "POST",
                    url,
                    timeout=15.0,
                    verify=verify_ssl,
                    data={"payload": payload_json},
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
            except httpx.RequestError as exc:
                _HOST_LAST_SENT[host_key] = time.monotonic()
                safe_exc = redact_sensitive_urls(str(exc))
                if attempt < len(retry_delays):
                    delay = retry_delays[attempt]
                    logger.warning(
                        "Synology Chat network error (%s) for %s; retrying (%d/%d) in %.1fs",
                        safe_exc,
                        host_key,
                        attempt + 1,
                        len(retry_delays),
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                raise RuntimeError(f"Synology Chat 연결 오류: {safe_exc}") from exc

            _HOST_LAST_SENT[host_key] = time.monotonic()

            if (resp.status_code == 429 or 500 <= resp.status_code < 600) and attempt < len(retry_delays):
                retry_after = parse_retry_after_header(resp.headers.get("Retry-After"))
                delay = max(retry_delays[attempt], retry_after or 0.0)
                logger.warning(
                    "Synology Chat HTTP %d for %s; retrying (%d/%d) in %.1fs",
                    resp.status_code,
                    host_key,
                    attempt + 1,
                    len(retry_delays),
                    delay,
                )
                await asyncio.sleep(delay)
                continue

            if resp.status_code != 200:
                raise RuntimeError(
                    f"Synology Chat 전송 실패 (HTTP {resp.status_code}): {redact_sensitive_urls(resp.text[:200])}"
                )

            try:
                body = resp.json()
            except ValueError:
                return

            if isinstance(body, dict) and body.get("success") is False:
                err = body.get("error")
                if _is_synology_rate_limit_error(err) and attempt < len(retry_delays):
                    delay = retry_delays[attempt]
                    logger.warning(
                        "Synology Chat rate limit (%s) for %s; retrying (%d/%d) in %.1fs",
                        err,
                        host_key,
                        attempt + 1,
                        len(retry_delays),
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                raise RuntimeError(f"Synology Chat API 오류: {redact_sensitive_urls(str(err))}")
            return
