from __future__ import annotations

import logging
from typing import Any

from app.database import db, utc_now_iso
from app.security import decrypt_secret_safe, redact_sensitive_urls
from app.services.delivery_policy import resolve_channel_delivery_policy
from app.services.filter_service import should_notify_channel
from app.services.notifiers.discord_bot import (
    build_discord_article_payload,
    build_discord_cve_payload,
    send_discord_webhook,
)
from app.services.notifiers.synology import (
    build_synology_article_text,
    build_synology_cve_text,
    send_synology_webhook,
)
from app.services.notifiers.telegram import (
    build_telegram_article_html,
    build_telegram_cve_html,
    send_telegram_message,
)

logger = logging.getLogger(__name__)

SECRET_CONFIG_KEYS = ("bot_token", "webhook_url", "outgoing_token")


def _record_delivery_log(
    article_id: int | None,
    channel: dict[str, Any],
    target_title: str,
    status: str,
    error_message: str = "",
) -> None:
    safe_error = redact_sensitive_urls(error_message or "")[:500]
    with db.connection() as conn:
        conn.execute(
            """
            INSERT INTO delivery_logs (
                article_id, channel_id, channel_name, platform, target_title, status, error_message, sent_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                article_id,
                channel.get("id"),
                channel.get("name", ""),
                channel.get("platform", ""),
                target_title[:300],
                status,
                safe_error,
                utc_now_iso(),
            ),
        )


def _hydrate_channel(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["enabled"] = bool(d.get("enabled"))
    d["notify_urgent_only"] = bool(d.get("notify_urgent_only"))
    d["notify_asset_only"] = bool(d.get("notify_asset_only"))
    cfg = db.parse_json_field(d.get("config_json"), {})
    if isinstance(cfg, dict):
        for sk in SECRET_CONFIG_KEYS:
            if isinstance(cfg.get(sk), str) and cfg[sk]:
                cfg[sk] = decrypt_secret_safe(cfg[sk])
    d["config"] = cfg
    d["feed_ids"] = db.parse_json_field(d.get("feed_ids_json"), [])
    d["asset_tags"] = db.parse_json_field(d.get("asset_tags_json"), [])
    return d


def get_all_channels(enabled_only: bool = False) -> list[dict[str, Any]]:
    query = "SELECT * FROM channels"
    if enabled_only:
        query += " WHERE enabled = 1"
    query += " ORDER BY id ASC"
    with db.connection() as conn:
        rows = conn.execute(query).fetchall()
    return [_hydrate_channel(r) for r in rows]


def get_channel_by_id(channel_id: int) -> dict[str, Any] | None:
    with db.connection() as conn:
        row = conn.execute("SELECT * FROM channels WHERE id = ?", (channel_id,)).fetchone()
    return _hydrate_channel(row) if row else None


async def send_article_to_channel(article: dict[str, Any], channel: dict[str, Any]) -> dict[str, Any]:
    platform = channel["platform"]
    cfg = channel["config"]
    title = article.get("title", "")
    policy = resolve_channel_delivery_policy(channel)
    public_base_url = db.get_public_base_url()
    try:
        if platform == "telegram":
            html_msg = build_telegram_article_html(article, public_base_url=public_base_url, channel=channel)
            await send_telegram_message(
                cfg.get("bot_token", ""),
                cfg.get("chat_id", ""),
                html_msg,
                send_interval_sec=policy["send_interval_sec"],
                retry_delay_sec=policy["retry_delay_sec"],
                max_retries=policy["max_retries"],
            )
        elif platform == "discord":
            payload = build_discord_article_payload(article, public_base_url=public_base_url, channel=channel)
            await send_discord_webhook(
                cfg.get("webhook_url", ""),
                payload,
                send_interval_sec=policy["send_interval_sec"],
                retry_delay_sec=policy["retry_delay_sec"],
                max_retries=policy["max_retries"],
            )
        elif platform == "synology":
            text = build_synology_article_text(article, public_base_url=public_base_url, channel=channel)
            verify_ssl = bool(cfg.get("verify_ssl", False))
            await send_synology_webhook(
                cfg.get("webhook_url", ""),
                text,
                verify_ssl=verify_ssl,
                send_interval_sec=policy["send_interval_sec"],
                retry_delay_sec=policy["retry_delay_sec"],
                max_retries=policy["max_retries"],
            )
        else:
            raise ValueError(f"지원하지 않는 플랫폼입니다: {platform}")

        _record_delivery_log(article.get("id"), channel, title, "sent")
        return {"channel_id": channel["id"], "channel_name": channel["name"], "platform": platform, "status": "sent"}
    except Exception as exc:
        err = redact_sensitive_urls(str(exc))
        logger.warning("Delivery failed [%s / %s]: %s", platform, channel["name"], err)
        _record_delivery_log(article.get("id"), channel, title, "failed", err)
        return {
            "channel_id": channel["id"],
            "channel_name": channel["name"],
            "platform": platform,
            "status": "failed",
            "error": err,
        }


async def dispatch_article(
    article: dict[str, Any],
    channel_ids: list[int] | None = None,
    bypass_filters: bool = False,
) -> list[dict[str, Any]]:
    """Send an article to matching enabled channels (or specified enabled channel_ids)."""
    channels = get_all_channels(enabled_only=True)
    if channel_ids is not None:
        target_set = set(channel_ids)
        channels = [c for c in channels if c["id"] in target_set]

    results: list[dict[str, Any]] = []
    for ch in channels:
        if not bypass_filters:
            allowed, reason = should_notify_channel(article, ch)
            if not allowed:
                results.append(
                    {
                        "channel_id": ch["id"],
                        "channel_name": ch["name"],
                        "platform": ch["platform"],
                        "status": "skipped",
                        "reason": reason,
                    }
                )
                continue
        res = await send_article_to_channel(article, ch)
        results.append(res)
    return results


async def dispatch_cve_report(cve_data: dict[str, Any], channel_ids: list[int] | None = None) -> list[dict[str, Any]]:
    """Share a CVE summary report directly to selected (or all) enabled channels."""
    channels = get_all_channels(enabled_only=True)
    if channel_ids is not None:
        target_set = set(channel_ids)
        channels = [c for c in channels if c["id"] in target_set]

    cve_id = cve_data.get("cve_id", "CVE")
    public_base_url = db.get_public_base_url()
    results: list[dict[str, Any]] = []
    for ch in channels:
        platform = ch["platform"]
        cfg = ch["config"]
        policy = resolve_channel_delivery_policy(ch)
        try:
            if platform == "telegram":
                await send_telegram_message(
                    cfg.get("bot_token", ""),
                    cfg.get("chat_id", ""),
                    build_telegram_cve_html(cve_data, public_base_url=public_base_url, channel=ch),
                    send_interval_sec=policy["send_interval_sec"],
                    retry_delay_sec=policy["retry_delay_sec"],
                    max_retries=policy["max_retries"],
                )
            elif platform == "discord":
                await send_discord_webhook(
                    cfg.get("webhook_url", ""),
                    build_discord_cve_payload(cve_data, public_base_url=public_base_url, channel=ch),
                    send_interval_sec=policy["send_interval_sec"],
                    retry_delay_sec=policy["retry_delay_sec"],
                    max_retries=policy["max_retries"],
                )
            elif platform == "synology":
                await send_synology_webhook(
                    cfg.get("webhook_url", ""),
                    build_synology_cve_text(cve_data, public_base_url=public_base_url, channel=ch),
                    verify_ssl=bool(cfg.get("verify_ssl", False)),
                    send_interval_sec=policy["send_interval_sec"],
                    retry_delay_sec=policy["retry_delay_sec"],
                    max_retries=policy["max_retries"],
                )
            else:
                raise ValueError(f"지원하지 않는 플랫폼: {platform}")
            _record_delivery_log(None, ch, f"[CVE 리포트] {cve_id}", "sent")
            results.append({"channel_id": ch["id"], "channel_name": ch["name"], "platform": platform, "status": "sent"})
        except Exception as exc:
            err = redact_sensitive_urls(str(exc))
            _record_delivery_log(None, ch, f"[CVE 리포트] {cve_id}", "failed", err)
            results.append(
                {
                    "channel_id": ch["id"],
                    "channel_name": ch["name"],
                    "platform": platform,
                    "status": "failed",
                    "error": err,
                }
            )
    return results


async def send_test_notification(channel_id: int) -> dict[str, Any]:
    """Send a test notification to verify credentials/webhooks for a single channel."""
    channel = get_channel_by_id(channel_id)
    if not channel:
        raise KeyError("채널을 찾을 수 없습니다.")

    brand_name = db.get_branding()["brand_name"]
    sample_article = {
        "id": None,
        "feed_name": f"{brand_name} 테스트",
        "source_group": "시스템 테스트",
        "title": "[테스트] 보호나라 · KISA 보안 취약점 알림 봇 연동 확인",
        "link": "https://knvd.krcert.or.kr/",
        "raw_summary": f"이 메시지가 보인다면 {brand_name} 알림 채널 연동이 정상적으로 완료된 것입니다.",
        "ai_summary": "- 연동 상태: 정상 연결 확인 완료\n- 지원 기능: 보호나라·KNVD·KISA 실시간 알림, CVE 요약, rpm -qa 자산 영향 분석\n- 명령어: /latest, /search, /cve, /asset, /status",
        "published_at": utc_now_iso(),
        "is_urgent": False,
        "cve_ids": "CVE-2024-3094",
        "affected_assets": [],
    }
    return await send_article_to_channel(sample_article, channel)
