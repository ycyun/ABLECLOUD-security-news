from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from app.database import db
from app.security import sanitize_http_url
from app.services.asset_matcher import format_asset_impact_report, format_asset_impact_summary
from app.services.cve_service import lookup_and_summarize_cve, normalize_cve_id


KNOWN_BOT_COMMANDS = {
    "help",
    "start",
    "도움말",
    "latest",
    "최근",
    "뉴스",
    "urgent",
    "긴급",
    "search",
    "검색",
    "find",
    "asset",
    "자산",
    "tag",
    "태그",
    "cve",
    "status",
    "상태",
}


def _format_article_line(row: dict[str, Any], fmt: str = "plain", base_url: str = "") -> str:
    prefix = "🚨 " if row.get("is_urgent") else "• "
    assets = db.parse_json_field(row.get("affected_assets_json"), [])
    asset_tags = [a.get("tag") for a in assets if a.get("tag")]
    asset_badge = f" [🎯 {', '.join(asset_tags)}]" if asset_tags else ""
    src = row.get("source_group") or row.get("feed_name") or "보안"
    title = row.get("title", "")
    link = sanitize_http_url(row.get("link"))
    date_part = (row.get("published_at") or "")[:10]
    art_id = row.get("id")
    feed_url = (
        sanitize_http_url(f"{base_url}/?article={int(art_id)}")
        if (base_url and art_id is not None and str(art_id).isdigit())
        else ""
    )

    if fmt == "telegram":
        from app.security import escape_html

        t = escape_html(title)
        l = escape_html(link)
        b = escape_html(asset_badge)
        s = escape_html(src)
        link_part = f"<a href=\"{l}\">{t}</a>" if l else t
        feed_part = f" · <a href=\"{escape_html(feed_url)}\">보안피드</a>" if feed_url else ""
        return f"{prefix}[{s}] {link_part}{b} ({date_part}){feed_part}"
    if fmt == "synology":
        link_part = f"<{link}|{title}>" if link else title
        feed_part = f" · <{feed_url}|보안피드>" if feed_url else ""
        return f"{prefix}[{src}] {link_part}{asset_badge} ({date_part}){feed_part}"
    # discord / markdown
    link_part = f"[{title}]({link})" if link else title
    feed_part = f" · [보안피드]({feed_url})" if feed_url else ""
    return f"{prefix}**[{src}]** {link_part}{asset_badge} `{date_part}`{feed_part}"


def command_prefix(fmt: str) -> str:
    """Return the command prefix for each chat platform ('!' for Discord & Synology, '/' for Telegram)."""
    return "!" if fmt in {"discord", "synology"} else "/"


def _normalize_command_text(raw_text: str) -> str:
    text = (raw_text or "").strip()
    if not text:
        return ""
    # Strip leading @mention if present
    text = re.sub(r"^@\S+\s+", "", text).strip()
    # Normalize "! latest" or "/ latest" into "!latest" / "/latest"
    text = re.sub(r"^([!/])\s+", r"\1", text)
    return text


def extract_bot_command_name(raw_text: str) -> str:
    """Return normalized command name for logging (e.g., latest, cve, asset, status, help, unknown)."""
    text = _normalize_command_text(raw_text)
    if not text:
        return "help"
    parts = text.split(maxsplit=1)
    cmd_token = parts[0].lower().lstrip("/!")
    if "@" in cmd_token:
        cmd_token = cmd_token.split("@", 1)[0]
    if not cmd_token or cmd_token in {"help", "start", "도움말"}:
        return "help"
    if cmd_token in {"latest", "최근", "뉴스"}:
        return "latest"
    if cmd_token in {"urgent", "긴급"}:
        return "urgent"
    if cmd_token in {"search", "검색", "find"}:
        return "search"
    if cmd_token in {"asset", "자산", "tag", "태그"}:
        return "asset"
    if cmd_token == "cve":
        return "cve"
    if cmd_token in {"status", "상태"}:
        return "status"
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE):
        return "cve"
    return cmd_token[:32] or "unknown"


async def handle_bot_command(raw_text: str, fmt: str = "plain") -> str:
    """Shared interactive bot command handler for Telegram, Discord, and Synology Chat.

    Supported commands:
      Telegram: /latest [N], /search <keyword>, /cve <CVE-YYYY-NNNN>, /asset <tag>, /urgent, /status, /help
      Discord & Synology Chat: !latest [N], !search <keyword>, !cve <CVE-YYYY-NNNN>, !asset <tag>, !urgent, !status, !help
    """
    result = await _dispatch_bot_command(raw_text, fmt=fmt)
    if fmt == "telegram":
        from app.services.notifiers.telegram import TELEGRAM_MAX_MESSAGE_LEN, truncate_telegram_html

        return truncate_telegram_html(result, TELEGRAM_MAX_MESSAGE_LEN)
    return result


async def _dispatch_bot_command(raw_text: str, fmt: str = "plain") -> str:
    prefix = command_prefix(fmt)
    text = _normalize_command_text(raw_text)
    if not text:
        return _help_text(fmt)

    parts = text.split(maxsplit=1)
    cmd_token = parts[0].lower().lstrip("/!")
    # Strip Telegram @BotName suffix from commands like /latest@MyBot
    if "@" in cmd_token:
        cmd_token = cmd_token.split("@", 1)[0]
    arg = parts[1].strip() if len(parts) > 1 else ""

    if not cmd_token or cmd_token in {"help", "start", "도움말"}:
        return _help_text(fmt)

    if cmd_token in {"latest", "최근", "뉴스"}:
        limit = 5
        if arg.isdigit():
            limit = max(1, min(10, int(arg)))
        return _cmd_latest(limit, fmt)

    if cmd_token in {"urgent", "긴급"}:
        return _cmd_urgent(fmt)

    if cmd_token in {"search", "검색", "find"}:
        if not arg:
            return f"검색할 키워드를 입력하세요. 예: {prefix}search Apache"
        return _cmd_search(arg, fmt)

    if cmd_token in {"asset", "자산", "tag", "태그"}:
        return _cmd_asset(arg, fmt)

    if cmd_token == "cve":
        if not arg:
            return f"조회할 CVE 번호를 입력하세요. 예: {prefix}cve CVE-2024-3094"
        return await _cmd_cve(arg, fmt)

    if cmd_token in {"status", "상태"}:
        return _cmd_status(fmt)

    # Convenience: if user just typed a bare CVE ID like "CVE-2024-3094"
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE):
        return await _cmd_cve(text, fmt)

    return f"알 수 없는 명령어입니다: {cmd_token}\n\n{_help_text(fmt)}"


def _help_text(fmt: str) -> str:
    prefix = command_prefix(fmt)
    branding = db.get_branding()
    brand_name = branding["brand_name"]
    raw_icon = branding["brand_icon"]
    icon = raw_icon if (raw_icon and not raw_icon.startswith("data:")) else "🛡️"
    return (
        f"{icon} {brand_name} 보안 취약점 봇 명령어 안내\n"
        f"• {prefix}latest [개수] — 최신 보호나라·KNVD·KISA 보안 공지 조회 (기본 5건)\n"
        f"• {prefix}urgent — 최근 긴급 보안 공지 조회\n"
        f"• {prefix}search <키워드> — 공지·취약점 키워드 검색\n"
        f"• {prefix}cve <CVE-YYYY-NNNN> — 특정 CVE 상세·CVSS·영향 자산 요약\n"
        f"• {prefix}asset [태그] — 내 자산 태그(예: v4.0.1-ccvm) 영향 공지 조회\n"
        f"• {prefix}status — 피드/수집/자산 현황 요약"
    )


def _cmd_latest(limit: int, fmt: str) -> str:
    base_url = db.get_public_base_url()
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT a.id, a.title, a.link, a.published_at, a.is_urgent, a.affected_assets_json,
                   f.name AS feed_name, f.source_group
            FROM articles a
            JOIN feeds f ON f.id = a.feed_id
            ORDER BY a.published_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    if not rows:
        return "아직 수집된 보안 공지가 없습니다. 웹 대시보드에서 RSS 동기화를 실행해 주세요."
    lines = [f"📰 최신 보안 취약점·공지 ({len(rows)}건)"]
    lines.extend(_format_article_line(dict(r), fmt, base_url=base_url) for r in rows)
    return "\n".join(lines)


def _cmd_urgent(fmt: str) -> str:
    base_url = db.get_public_base_url()
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT a.id, a.title, a.link, a.published_at, a.is_urgent, a.affected_assets_json,
                   f.name AS feed_name, f.source_group
            FROM articles a
            JOIN feeds f ON f.id = a.feed_id
            WHERE a.is_urgent = 1
            ORDER BY a.published_at DESC
            LIMIT 7
            """
        ).fetchall()
    if not rows:
        return "현재 등록된 긴급 보안 공지가 없습니다."
    lines = [f"🚨 최근 긴급 보안 공지 ({len(rows)}건)"]
    lines.extend(_format_article_line(dict(r), fmt, base_url=base_url) for r in rows)
    return "\n".join(lines)


def _cmd_search(keyword: str, fmt: str) -> str:
    base_url = db.get_public_base_url()
    like = f"%{keyword}%"
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT a.id, a.title, a.link, a.published_at, a.is_urgent, a.affected_assets_json,
                   f.name AS feed_name, f.source_group
            FROM articles a
            JOIN feeds f ON f.id = a.feed_id
            WHERE a.title LIKE ? OR a.raw_summary LIKE ? OR a.cve_ids LIKE ?
            ORDER BY a.published_at DESC
            LIMIT 7
            """,
            (like, like, like),
        ).fetchall()
    if not rows:
        return f"'{keyword}'에 대한 검색 결과가 없습니다."
    lines = [f"🔎 '{keyword}' 검색 결과 ({len(rows)}건)"]
    lines.extend(_format_article_line(dict(r), fmt, base_url=base_url) for r in rows)
    return "\n".join(lines)


def _cmd_asset(tag_query: str, fmt: str) -> str:
    with db.connection() as conn:
        if not tag_query:
            profiles = conn.execute(
                "SELECT tag, package_count, enabled FROM asset_profiles ORDER BY tag ASC"
            ).fetchall()
            if not profiles:
                return "등록된 자산(rpm -qa) 태그가 없습니다. 웹 대시보드의 '자산/기술스택 관리'에서 추가해 주세요."
            lines = [f"🎯 등록된 자산 태그 목록 (조회: {command_prefix(fmt)}asset <태그>)"]
            for p in profiles:
                st = "활성" if p["enabled"] else "비활성"
                lines.append(f"• {p['tag']} — 패키지 {p['package_count']}개 ({st})")
            return "\n".join(lines)

        profile = conn.execute(
            "SELECT tag, package_count, enabled FROM asset_profiles WHERE LOWER(tag) = LOWER(?)",
            (tag_query,),
        ).fetchone()
        if not profile:
            all_tags = [
                r["tag"] for r in conn.execute("SELECT tag FROM asset_profiles ORDER BY tag ASC").fetchall()
            ]
            hint = f"\n등록된 태그: {', '.join(all_tags)}" if all_tags else "\n등록된 자산 태그가 없습니다."
            return f"⚠️ '{tag_query}' 자산 태그를 찾을 수 없습니다.{hint}"

        exact_tag = profile["tag"]
        rows = conn.execute(
            """
            SELECT a.id, a.title, a.link, a.published_at, a.is_urgent, a.affected_assets_json,
                   f.name AS feed_name, f.source_group
            FROM articles a
            JOIN feeds f ON f.id = a.feed_id
            WHERE EXISTS (
                SELECT 1
                FROM json_each(CASE WHEN json_valid(a.affected_assets_json) THEN a.affected_assets_json ELSE '[]' END) AS je
                WHERE json_extract(je.value, '$.tag') = ?
            )
            ORDER BY a.published_at DESC
            LIMIT 7
            """,
            (exact_tag,),
        ).fetchall()
    if not rows:
        return f"✅ '{exact_tag}' 자산 태그(패키지 {profile['package_count']}개)에 현재 영향을 주는 수집 공지가 없습니다."
    base_url = db.get_public_base_url()
    lines = [f"🎯 '{exact_tag}' (패키지 {profile['package_count']}개) 영향 보안 공지 ({len(rows)}건)"]
    lines.extend(_format_article_line(dict(r), fmt, base_url=base_url) for r in rows)
    return "\n".join(lines)


async def _cmd_cve(raw_cve: str, fmt: str) -> str:
    try:
        cve_id = normalize_cve_id(raw_cve)
    except ValueError as exc:
        return str(exc)

    try:
        data = await lookup_and_summarize_cve(cve_id)
    except Exception as exc:
        return f"⚠️ {cve_id} 조회 실패: {exc}"

    score = data.get("cvss_score")
    sev = data.get("cvss_severity") or "UNKNOWN"
    score_txt = f"{score:.1f} ({sev})" if isinstance(score, (int, float)) else sev
    asset_report = format_asset_impact_report(data.get("affected_assets") or [])
    summary = data.get("ai_summary") or data.get("description") or ""
    nvd_url = sanitize_http_url(data.get("nvd_url")) or f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    base_url = db.get_public_base_url()
    deep_url = sanitize_http_url(f"{base_url}/cve/{quote(cve_id, safe='')}") if base_url else ""
    brand_name = db.get_branding()["brand_name"]
    related = data.get("related_articles") or []

    if fmt == "telegram":
        from app.security import escape_html

        lines = [
            f"🔍 <b>{escape_html(cve_id)}</b> | CVSS: <b>{escape_html(score_txt)}</b>",
        ]
        if asset_report:
            lines.append(f"\n🎯 <b>영향 받는 내 자산 및 조치 권고</b>\n{escape_html(asset_report)}")
        if related:
            lines.append("\n📌 <b>국내 보호나라·KISA 공지 (바로가기)</b>")
            for a in related[:5]:
                src = escape_html(a.get("source_group") or "국내공지")
                dt = escape_html((a.get("published_at") or "")[:10])
                safe_link = sanitize_http_url(a.get("link"))
                safe_title = escape_html(a.get("title") or "")
                if safe_link:
                    lines.append(f"▶ [{src}] <a href=\"{escape_html(safe_link)}\"><b>{safe_title}</b></a> ({dt})")
                else:
                    lines.append(f"▶ [{src}] <b>{safe_title}</b> ({dt})")
        lines.append(f"\n🧠 <b>요약</b>\n{escape_html(summary)}")
        lines.append(f"\n🌐 <a href=\"{escape_html(nvd_url)}\">NVD 영문 원문 보기</a>")
        if deep_url:
            lines.append(f"📊 <a href=\"{escape_html(deep_url)}\">{escape_html(brand_name)}에서 상세/자산 영향 보기</a>")
        return "\n".join(lines)

    if fmt == "synology":
        lines = [f"🔍 [{cve_id}] CVSS: {score_txt}"]
        if asset_report:
            lines.append(f"\n🎯 [영향 받는 내 자산 및 조치 권고]\n{asset_report}")
        if related:
            lines.append("\n📌 [국내 보호나라·KISA 공지 바로가기]")
            for a in related[:5]:
                src = a.get("source_group") or "국내공지"
                dt = (a.get("published_at") or "")[:10]
                safe_link = sanitize_http_url(a.get("link"))
                title_txt = a.get("title") or ""
                if safe_link:
                    lines.append(f"▶ [{src}] <{safe_link}|{title_txt}> ({dt})")
                else:
                    lines.append(f"▶ [{src}] {title_txt} ({dt})")
        lines.append(f"\n🧠 요약\n{summary}")
        lines.append(f"\n🌐 NVD 원문: <{nvd_url}|NVD 상세 보기>")
        if deep_url:
            lines.append(f"📊 <{deep_url}|{brand_name}에서 상세/자산 영향 보기>")
        return "\n".join(lines)

    # discord / plain
    lines = [f"🔍 **{cve_id}** | CVSS: **{score_txt}**"]
    if asset_report:
        lines.append(f"\n🎯 **영향 받는 내 자산 및 조치 권고**\n{asset_report}")
    if related:
        lines.append("\n📌 **국내 보호나라·KISA 공지 (바로가기)**")
        for a in related[:5]:
            src = a.get("source_group") or "국내공지"
            dt = (a.get("published_at") or "")[:10]
            safe_link = sanitize_http_url(a.get("link"))
            title_txt = a.get("title") or ""
            if safe_link:
                lines.append(f"▶ **[{src}]** [{title_txt}]({safe_link}) `{dt}`")
            else:
                lines.append(f"▶ **[{src}]** {title_txt} `{dt}`")
    lines.append(f"\n🧠 **요약**\n{summary}")
    lines.append(f"\n🌐 [NVD 영문 원문 보기]({nvd_url})")
    if deep_url:
        lines.append(f"📊 [{brand_name}에서 상세/자산 영향 보기]({deep_url})")
    return "\n".join(lines)


def _format_local_datetime(iso_str: str | None) -> str:
    if not iso_str or iso_str == "없음":
        return "없음"
    raw = iso_str.strip()
    try:
        normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        local_dt = dt.astimezone()
        tz_name = local_dt.tzname() or ""
        return f"{local_dt.strftime('%Y-%m-%d %H:%M:%S')} {tz_name}".strip()
    except Exception:
        return raw[:19].replace("T", " ")


def _cmd_status(fmt: str) -> str:
    with db.connection() as conn:
        feed_active = conn.execute("SELECT COUNT(*) AS c FROM feeds WHERE enabled = 1").fetchone()["c"]
        art_total = conn.execute("SELECT COUNT(*) AS c FROM articles").fetchone()["c"]
        urgent_total = conn.execute("SELECT COUNT(*) AS c FROM articles WHERE is_urgent = 1").fetchone()["c"]
        asset_profiles = conn.execute("SELECT COUNT(*) AS c FROM asset_profiles WHERE enabled = 1").fetchone()["c"]
        ch_active = conn.execute("SELECT COUNT(*) AS c FROM channels WHERE enabled = 1").fetchone()["c"]
        last_sync = conn.execute("SELECT MAX(last_fetched_at) AS t FROM feeds").fetchone()["t"] or "없음"
    brand_name = db.get_branding()["brand_name"]
    return (
        f"📊 {brand_name} 시스템 현황\n"
        f"• 활성 RSS 피드: {feed_active}개\n"
        f"• 누적 보안 공지: {art_total}건 (긴급 {urgent_total}건)\n"
        f"• 등록 자산 태그: {asset_profiles}개\n"
        f"• 활성 알림 채널: {ch_active}개\n"
        f"• 마지막 동기화: {_format_local_datetime(last_sync)}"
    )
