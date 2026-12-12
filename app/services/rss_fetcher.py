from __future__ import annotations

import calendar
import hashlib
import json
import logging
import time
from datetime import datetime, timezone
from typing import Any

import feedparser

from app.database import DEFAULT_URGENT_KEYWORDS, db, utc_now_iso
from app.network_policy import safe_async_request
from app.security import sanitize_http_url, strip_html
from app.services.activity_logger import record_sync_log
from app.services.asset_matcher import match_text_against_assets
from app.services.cve_service import extract_cve_ids, lookup_and_summarize_cve
from app.services.filter_service import detect_urgent_keywords
from app.services.summarizer import summarize_article

logger = logging.getLogger(__name__)

RSS_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; VulnWatchBot/1.0; +https://github.com/vulnwatch)",
    "Accept": "application/rss+xml, application/xml, text/xml, */*;q=0.8",
}


def _parse_entry_date(entry: Any) -> str:
    for attr in ("published_parsed", "updated_parsed", "created_parsed"):
        ts = getattr(entry, attr, None)
        if ts:
            try:
                epoch = calendar.timegm(ts)
                return datetime.fromtimestamp(epoch, tz=timezone.utc).replace(microsecond=0).isoformat()
            except Exception:
                pass
    return utc_now_iso()


def _make_guid_hash(feed_id: int, entry: Any, title: str, link: str) -> str:
    raw_id = getattr(entry, "id", None) or getattr(entry, "guid", None) or link or title
    key = f"{feed_id}:{raw_id.strip()}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def parse_rss_xml(xml_bytes: bytes | str) -> list[dict[str, Any]]:
    """Parse raw RSS/Atom XML bytes or string into normalized entry dicts."""
    parsed = feedparser.parse(xml_bytes)
    entries: list[dict[str, Any]] = []
    for entry in parsed.entries:
        title = strip_html(getattr(entry, "title", "") or "", max_len=400)
        link = sanitize_http_url(getattr(entry, "link", "") or "")
        if not title:
            continue
        raw_desc = (
            getattr(entry, "summary", None)
            or getattr(entry, "description", None)
            or (entry.content[0].value if getattr(entry, "content", None) else "")
        )
        summary = strip_html(raw_desc, max_len=1500)
        entries.append(
            {
                "entry": entry,
                "title": title,
                "link": link,
                "raw_summary": summary,
                "published_at": _parse_entry_date(entry),
            }
        )
    return entries


async def fetch_feed_xml(url: str, timeout: float = 15.0) -> bytes:
    """Fetch RSS XML over HTTP(S) with SSRF checks, manual redirect validation, and 5MB cap."""
    resp = await safe_async_request(
        "GET",
        url,
        timeout=timeout,
        headers=RSS_HEADERS,
        max_redirects=5,
        max_bytes=5 * 1024 * 1024,
    )
    resp.raise_for_status()
    return resp.content


def _merge_asset_impacts(impact_lists: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Merge asset impacts across multiple CVEs for an article, preferring version_range matches."""
    by_tag: dict[str, dict[str, dict[str, Any]]] = {}
    tag_order: list[str] = []
    for impacts in impact_lists:
        for item in impacts:
            tag = item.get("tag", "")
            if not tag:
                continue
            if tag not in by_tag:
                by_tag[tag] = {}
                tag_order.append(tag)
            for m in item.get("matches") or []:
                prod = m.get("product") or m.get("package_name") or ""
                if not prod:
                    continue
                existing = by_tag[tag].get(prod)
                if not existing or (existing.get("match_type") != "version_range" and m.get("match_type") == "version_range"):
                    by_tag[tag][prod] = m
    return [{"tag": t, "matches": list(by_tag[t].values())} for t in tag_order if by_tag[t]]


async def _enrich_article_cves(art: dict[str, Any], max_cves: int = 5) -> list[dict[str, Any]]:
    """Auto-lookup CVSS + affected version ranges + summary for CVEs found in a new RSS article,
    then upgrade the article's affected_assets and urgency with precision CPE version matching."""
    cve_list = [c.strip() for c in (art.get("cve_ids") or "").split(",") if c.strip()]
    if not cve_list:
        return []

    enriched_cves: list[dict[str, Any]] = []
    cve_impact_lists: list[list[dict[str, Any]]] = []
    any_structured_cpe = False
    elevated_urgent = bool(art.get("is_urgent"))

    for cid in cve_list[:max_cves]:
        try:
            cve_data = await lookup_and_summarize_cve(cid, refresh=False)
            enriched_cves.append(cve_data)
            if cve_data.get("affected_products"):
                any_structured_cpe = True
            if cve_data.get("affected_assets"):
                cve_impact_lists.append(cve_data["affected_assets"])
            sev = (cve_data.get("cvss_severity") or "").upper()
            score = cve_data.get("cvss_score")
            if sev in {"CRITICAL", "HIGH"} or (isinstance(score, (int, float)) and score >= 7.0):
                elevated_urgent = True
        except Exception as exc:
            logger.warning("Auto CVE enrich failed for %s: %s", cid, exc)

    if not enriched_cves:
        return []

    # If we got structured CPE version ranges from NVD/CVE.org, trust precision CPE impacts
    # (prevents false positives on patched versions); otherwise merge with text impacts.
    if any_structured_cpe:
        final_assets = _merge_asset_impacts(cve_impact_lists)
    else:
        final_assets = _merge_asset_impacts([*cve_impact_lists, art.get("affected_assets") or []])

    art["affected_assets"] = final_assets
    art["is_urgent"] = elevated_urgent
    art["enriched_cves"] = enriched_cves

    # If article doesn't have an AI summary yet and a single CVE has one, reuse it cleanly
    if not art.get("ai_summary") and len(enriched_cves) == 1 and enriched_cves[0].get("ai_summary"):
        art["ai_summary"] = enriched_cves[0]["ai_summary"]

    with db.connection() as conn:
        conn.execute(
            """
            UPDATE articles
            SET affected_assets_json = ?, is_urgent = ?, ai_summary = ?
            WHERE id = ?
            """,
            (
                json.dumps(final_assets, ensure_ascii=False),
                1 if elevated_urgent else 0,
                art.get("ai_summary") or "",
                art["id"],
            ),
        )
    return enriched_cves


async def ingest_feed_entries(
    feed: dict[str, Any],
    parsed_entries: list[dict[str, Any]],
    notify: bool = True,
) -> dict[str, Any]:
    """Store newly discovered entries for a feed, auto-enrich CVEs, match assets, summarize, and dispatch alerts."""
    from app.services.dispatcher import dispatch_article

    feed_id = feed["id"]
    was_initialized = bool(feed.get("initialized"))
    skip_initial = db.get_setting("skip_initial_sync_notifications", "true").lower() == "true"
    urgent_kw_csv = db.get_setting("urgent_keywords", DEFAULT_URGENT_KEYWORDS)
    ollama_auto_mode = db.get_setting("ollama_auto_mode", "urgent").lower()
    auto_cve_enrich = db.get_setting("auto_cve_enrich", "true").lower() == "true"
    auto_cve_max = max(1, min(20, int(db.get_setting("auto_cve_max_per_article", "5") or "5")))

    new_articles: list[dict[str, Any]] = []
    now = utc_now_iso()

    for item in parsed_entries:
        title = item["title"]
        link = item["link"]
        raw_summary = item["raw_summary"]
        published_at = item["published_at"]
        guid_hash = _make_guid_hash(feed_id, item["entry"], title, link)

        is_urgent, matched_kws = detect_urgent_keywords(title, raw_summary, urgent_kw_csv)
        cve_ids = extract_cve_ids(f"{title}\n{raw_summary}\n{link}")
        affected_assets = match_text_against_assets(f"{title}\n{raw_summary}")

        with db.connection() as conn:
            exists = conn.execute("SELECT id FROM articles WHERE guid_hash = ?", (guid_hash,)).fetchone()
            if exists:
                continue

            cur = conn.execute(
                """
                INSERT INTO articles (
                    feed_id, guid_hash, title, link, raw_summary, ai_summary,
                    published_at, fetched_at, is_urgent, matched_keywords,
                    cve_ids, affected_assets_json
                ) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?)
                """,
                (
                    feed_id,
                    guid_hash,
                    title,
                    link,
                    raw_summary,
                    published_at,
                    now,
                    1 if is_urgent else 0,
                    ", ".join(matched_kws),
                    ", ".join(cve_ids),
                    json.dumps(affected_assets, ensure_ascii=False),
                ),
            )
            article_id = cur.lastrowid

        article_dict = {
            "id": article_id,
            "feed_id": feed_id,
            "feed_name": feed["name"],
            "source_group": feed["source_group"],
            "title": title,
            "link": link,
            "raw_summary": raw_summary,
            "ai_summary": "",
            "published_at": published_at,
            "fetched_at": now,
            "is_urgent": is_urgent,
            "matched_keywords": ", ".join(matched_kws),
            "cve_ids": ", ".join(cve_ids),
            "affected_assets": affected_assets,
            "enriched_cves": [],
        }
        new_articles.append(article_dict)

    with db.connection() as conn:
        conn.execute(
            """
            UPDATE feeds
            SET initialized = 1, last_fetched_at = ?, last_status = 'ok', last_error = ''
            WHERE id = ?
            """,
            (now, feed_id),
        )

    should_send = notify and (was_initialized or not skip_initial)
    dispatched_count = 0
    enriched_cve_count = 0

    if should_send and new_articles:
        # Process oldest-first so chat notifications arrive in chronological order
        for art in reversed(new_articles):
            # 1. Auto-enrich CVEs (CVSS + version range + summary + precision asset impact)
            if auto_cve_enrich and art.get("cve_ids"):
                enriched = await _enrich_article_cves(art, max_cves=auto_cve_max)
                enriched_cve_count += len(enriched)

            # 2. Generate article-level AI summary if configured and not already populated
            want_ai = ollama_auto_mode == "all" or (
                ollama_auto_mode == "urgent" and (art["is_urgent"] or bool(art["affected_assets"]))
            )
            if want_ai and not art.get("ai_summary"):
                cve_list = [c.strip() for c in art["cve_ids"].split(",") if c.strip()]
                summary_text, _ = await summarize_article(art["title"], art["raw_summary"], cve_list)
                art["ai_summary"] = summary_text
                with db.connection() as conn:
                    conn.execute("UPDATE articles SET ai_summary = ? WHERE id = ?", (summary_text, art["id"]))

            # 3. Dispatch to matching bot channels (including asset-impact filtered channels)
            results = await dispatch_article(art)
            dispatched_count += sum(1 for r in results if r.get("status") == "sent")

    return {
        "feed_id": feed_id,
        "feed_name": feed["name"],
        "status": "ok",
        "fetched_entries": len(parsed_entries),
        "new_articles": len(new_articles),
        "enriched_cves": enriched_cve_count,
        "initial_sync_skipped_notify": (not was_initialized and skip_initial and len(new_articles) > 0),
        "dispatched": dispatched_count,
    }


async def sync_single_feed(
    feed_id: int,
    notify: bool = True,
    *,
    trigger_type: str = "manual_single",
    actor: str = "system",
) -> dict[str, Any]:
    with db.connection() as conn:
        row = conn.execute("SELECT * FROM feeds WHERE id = ?", (feed_id,)).fetchone()
    if not row:
        raise KeyError("피드를 찾을 수 없습니다.")
    feed = dict(row)
    now = utc_now_iso()
    started = time.perf_counter()
    try:
        xml_bytes = await fetch_feed_xml(feed["url"])
        entries = parse_rss_xml(xml_bytes)
        result = await ingest_feed_entries(feed, entries, notify=notify)
        duration_ms = int((time.perf_counter() - started) * 1000)
        record_sync_log(
            trigger_type=trigger_type,
            feed_id=feed_id,
            feed_name=feed["name"],
            source_group=feed.get("source_group", ""),
            status="ok",
            fetched_entries=result.get("fetched_entries", 0),
            new_articles=result.get("new_articles", 0),
            enriched_cves=result.get("enriched_cves", 0),
            dispatched=result.get("dispatched", 0),
            initial_sync_skipped=bool(result.get("initial_sync_skipped_notify")),
            duration_ms=duration_ms,
            actor=actor,
        )
        return result
    except Exception as exc:
        err_msg = str(exc)[:500]
        duration_ms = int((time.perf_counter() - started) * 1000)
        logger.warning("Failed to sync feed %s (%s): %s", feed["name"], feed["url"], err_msg)
        with db.connection() as conn:
            conn.execute(
                "UPDATE feeds SET last_fetched_at = ?, last_status = 'error', last_error = ? WHERE id = ?",
                (now, err_msg, feed_id),
            )
        record_sync_log(
            trigger_type=trigger_type,
            feed_id=feed_id,
            feed_name=feed["name"],
            source_group=feed.get("source_group", ""),
            status="error",
            duration_ms=duration_ms,
            actor=actor,
            error_message=err_msg,
        )
        return {
            "feed_id": feed_id,
            "feed_name": feed["name"],
            "status": "error",
            "error": err_msg,
            "new_articles": 0,
            "dispatched": 0,
        }


async def sync_all_enabled_feeds(
    notify: bool = True,
    *,
    trigger_type: str = "scheduled",
    actor: str = "system",
) -> list[dict[str, Any]]:
    with db.connection() as conn:
        rows = conn.execute("SELECT id FROM feeds WHERE enabled = 1 ORDER BY id ASC").fetchall()
    results: list[dict[str, Any]] = []
    for row in rows:
        res = await sync_single_feed(row["id"], notify=notify, trigger_type=trigger_type, actor=actor)
        results.append(res)
    return results
