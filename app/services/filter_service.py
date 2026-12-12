from __future__ import annotations

import json
from typing import Any


def parse_csv_keywords(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [kw.strip() for kw in raw.replace("\n", ",").split(",") if kw.strip()]


def detect_urgent_keywords(title: str, summary: str, urgent_keywords_csv: str) -> tuple[bool, list[str]]:
    """Detect whether an article matches any configured urgent keyword."""
    haystack = f"{title}\n{summary}".lower()
    keywords = parse_csv_keywords(urgent_keywords_csv)
    matched: list[str] = []
    for kw in keywords:
        if kw.lower() in haystack:
            matched.append(kw)
    return (len(matched) > 0, matched)


def is_high_or_critical_cve(cve_data: dict[str, Any]) -> bool:
    """Return True if a CVE has CRITICAL/HIGH severity or CVSS score >= 7.0."""
    sev = (cve_data.get("cvss_severity") or "").strip().upper()
    score = cve_data.get("cvss_score")
    return sev in {"CRITICAL", "HIGH"} or (isinstance(score, (int, float)) and score >= 7.0)


def evaluate_article_urgency(
    *,
    has_urgent_keyword: bool,
    has_high_cvss: bool = False,
    affected_assets: list[dict[str, Any]] | None = None,
    require_asset_match: bool = True,
) -> bool:
    """Evaluate final urgency flag combining keyword/CVSS signals with optional asset-impact requirement."""
    if not (has_urgent_keyword or has_high_cvss):
        return False
    if require_asset_match:
        return bool(affected_assets)
    return True


def should_notify_channel(article: dict[str, Any], channel: dict[str, Any]) -> tuple[bool, str]:
    """Evaluate whether a channel should receive a notification for the given article.

    Returns (allowed, reason).
    """
    if not channel.get("enabled"):
        return False, "channel_disabled"

    # 1. Feed subscription filter
    feed_ids = channel.get("feed_ids")
    if isinstance(feed_ids, str):
        try:
            feed_ids = json.loads(feed_ids)
        except Exception:
            feed_ids = []
    if feed_ids and article.get("feed_id") not in feed_ids:
        return False, "feed_not_subscribed"

    # 2. Affected asset tags filter
    affected_assets = article.get("affected_assets")
    if isinstance(affected_assets, str):
        try:
            affected_assets = json.loads(affected_assets)
        except Exception:
            affected_assets = []
    article_tags = {item.get("tag") for item in (affected_assets or []) if item.get("tag")}

    asset_tags = channel.get("asset_tags")
    if isinstance(asset_tags, str):
        try:
            asset_tags = json.loads(asset_tags)
        except Exception:
            asset_tags = []

    if channel.get("notify_asset_only") and not article_tags:
        return False, "no_asset_impact"

    if asset_tags and not (article_tags & set(asset_tags)):
        return False, "asset_tag_not_matched"

    # 3. Urgent-only filter
    if channel.get("notify_urgent_only") and not article.get("is_urgent"):
        return False, "not_urgent"

    haystack = f"{article.get('title', '')}\n{article.get('raw_summary', '')}\n{article.get('cve_ids', '')}".lower()

    # 4. Exclude keywords
    exclude_kws = parse_csv_keywords(channel.get("exclude_keywords"))
    for kw in exclude_kws:
        if kw.lower() in haystack:
            return False, f"excluded_by:{kw}"

    # 5. Include keywords
    include_kws = parse_csv_keywords(channel.get("include_keywords"))
    if include_kws:
        if not any(kw.lower() in haystack for kw in include_kws):
            return False, "include_keyword_not_matched"

    return True, "matched"
