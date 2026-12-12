from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from app.database import db
from app.security import escape_html, sanitize_http_url
from app.services.asset_matcher import format_asset_impact_report

DEFAULT_ARTICLE_TEMPLATE = (
    "{urgent_prefix} [{source}] {title}\n\n"
    "{asset_section}\n"
    "{cves_section}\n"
    "{summary_section}\n\n"
    "📅 {published_at}\n"
    "{links_section}"
)

DEFAULT_CVE_TEMPLATE = (
    "🔍 [CVE 요약] {cve_id} | CVSS: {cvss}\n\n"
    "{asset_section}\n"
    "{related_section}\n"
    "{summary_section}\n\n"
    "{links_section}"
)

ARTICLE_TEMPLATE_VARIABLES: list[dict[str, str]] = [
    {"token": "{brand_name}", "label": "서비스명"},
    {"token": "{bot_name}", "label": "봇 표시명"},
    {"token": "{urgent_prefix}", "label": "긴급/일반 아이콘"},
    {"token": "{urgent_tag}", "label": "긴급 텍스트"},
    {"token": "{source}", "label": "출처 그룹"},
    {"token": "{feed_name}", "label": "피드명"},
    {"token": "{title}", "label": "공지 제목"},
    {"token": "{asset_section}", "label": "자산 영향 블록"},
    {"token": "{asset_impact}", "label": "자산 영향 본문"},
    {"token": "{cves_section}", "label": "CVE 블록"},
    {"token": "{cves}", "label": "CVE 목록"},
    {"token": "{summary_section}", "label": "요약 블록"},
    {"token": "{summary}", "label": "요약 본문"},
    {"token": "{keywords}", "label": "매칭 키워드"},
    {"token": "{published_at}", "label": "게시일시"},
    {"token": "{feed_url}", "label": "보안피드 URL"},
    {"token": "{feed_link}", "label": "보안피드 링크"},
    {"token": "{original_url}", "label": "원문 URL"},
    {"token": "{original_link}", "label": "원문 링크"},
    {"token": "{cve_url}", "label": "CVE 상세 URL"},
    {"token": "{links_section}", "label": "전체 링크 블록"},
]

CVE_TEMPLATE_VARIABLES: list[dict[str, str]] = [
    {"token": "{brand_name}", "label": "서비스명"},
    {"token": "{bot_name}", "label": "봇 표시명"},
    {"token": "{cve_id}", "label": "CVE 번호"},
    {"token": "{cvss}", "label": "CVSS 점수·등급"},
    {"token": "{cvss_score}", "label": "CVSS 점수"},
    {"token": "{cvss_severity}", "label": "심각도"},
    {"token": "{cwe}", "label": "CWE"},
    {"token": "{source}", "label": "데이터 출처"},
    {"token": "{asset_section}", "label": "자산 영향 블록"},
    {"token": "{asset_impact}", "label": "자산 영향 본문"},
    {"token": "{related_section}", "label": "국내 공지 블록"},
    {"token": "{summary_section}", "label": "요약 블록"},
    {"token": "{summary}", "label": "요약 본문"},
    {"token": "{cve_url}", "label": "대시보드 CVE URL"},
    {"token": "{cve_link}", "label": "대시보드 CVE 링크"},
    {"token": "{nvd_url}", "label": "NVD 원문 URL"},
    {"token": "{nvd_link}", "label": "NVD 원문 링크"},
    {"token": "{links_section}", "label": "전체 링크 블록"},
]

_TOKEN_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")
_EXCESS_NEWLINES_RE = re.compile(r"\n{3,}")


def get_global_message_templates() -> dict[str, str]:
    """Return configured global custom templates ('' means built-in default)."""
    raw = db.get_setting("bot_message_templates", "{}")
    parsed = db.parse_json_field(raw, {})
    if not isinstance(parsed, dict):
        parsed = {}
    return {
        "article": str(parsed.get("article") or "").strip(),
        "cve": str(parsed.get("cve") or "").strip(),
    }


def save_global_message_templates(templates: dict[str, Any]) -> dict[str, str]:
    if not isinstance(templates, dict):
        raise ValueError("템플릿 설정 형식이 올바르지 않습니다.")
    current = get_global_message_templates()
    for key in ("article", "cve"):
        if key in templates and templates[key] is not None:
            val = str(templates[key]).strip()
            if len(val) > 4000:
                raise ValueError(f"{key} 메시지 템플릿은 4000자 이하여야 합니다.")
            # If user saves exact built-in default, normalize to '' (use built-in default)
            default_tpl = DEFAULT_ARTICLE_TEMPLATE if key == "article" else DEFAULT_CVE_TEMPLATE
            current[key] = "" if val == default_tpl.strip() else val
    db.set_setting("bot_message_templates", json.dumps(current, ensure_ascii=False))
    return current


def resolve_effective_template(
    kind: str,
    channel: dict[str, Any] | None = None,
    override_template: str | None = None,
) -> str:
    """Resolve active custom template string (returns '' when built-in rich layout should be used)."""
    default_tpl = (DEFAULT_ARTICLE_TEMPLATE if kind == "article" else DEFAULT_CVE_TEMPLATE).strip()
    if override_template is not None:
        ov = str(override_template).strip()
        return "" if (not ov or ov == default_tpl) else ov

    if channel and isinstance(channel.get("config"), dict):
        cfg_key = "custom_article_template" if kind == "article" else "custom_cve_template"
        ch_tpl = str(channel["config"].get(cfg_key) or "").strip()
        if ch_tpl:
            return "" if ch_tpl == default_tpl else ch_tpl

    global_tpls = get_global_message_templates()
    g_tpl = global_tpls.get(kind, "").strip()
    return "" if (not g_tpl or g_tpl == default_tpl) else g_tpl


def _clean_base_url(public_base_url: str | None = None) -> str:
    raw_base = db.get_public_base_url() if public_base_url is None else public_base_url
    return sanitize_http_url(raw_base).rstrip("/")


def resolve_article_feed_url(article: dict[str, Any], public_base_url: str | None = None) -> str:
    """Return deep-link URL directly to the specific security feed item `/?article=<id>` (or `/` if no id)."""
    base_url = _clean_base_url(public_base_url)
    if not base_url:
        return ""
    art_id = article.get("id")
    if art_id is not None and str(art_id).strip().isdigit():
        return sanitize_http_url(f"{base_url}/?article={int(str(art_id).strip())}")
    return sanitize_http_url(f"{base_url}/")


def resolve_first_cve_id(article: dict[str, Any]) -> str:
    for item in article.get("enriched_cves") or []:
        if isinstance(item, dict) and item.get("cve_id"):
            first_cve = str(item["cve_id"]).strip().upper()
            if first_cve:
                return first_cve
    if article.get("cve_ids"):
        for part in str(article.get("cve_ids")).split(","):
            cand = part.strip().upper()
            if cand:
                return cand
    return ""


def resolve_article_context_deep_url(article: dict[str, Any], public_base_url: str | None = None) -> str:
    """Return secondary context deep-link (`/cve/<CVE>` or `/?asset=<tag>` or `/`)."""
    base_url = _clean_base_url(public_base_url)
    if not base_url:
        return ""

    first_cve = resolve_first_cve_id(article)
    if first_cve:
        return sanitize_http_url(f"{base_url}/cve/{quote(first_cve, safe='')}")

    for item in article.get("affected_assets") or []:
        if isinstance(item, dict) and item.get("tag"):
            first_tag = str(item["tag"]).strip()
            if first_tag:
                return sanitize_http_url(f"{base_url}/?asset={quote(first_tag, safe='')}")

    return sanitize_http_url(f"{base_url}/")


def resolve_cve_deep_url(raw_cve_id: str, public_base_url: str | None = None) -> str:
    base_url = _clean_base_url(public_base_url)
    if not base_url:
        return ""
    cve_clean = (raw_cve_id or "").strip().upper()
    if not cve_clean:
        return sanitize_http_url(f"{base_url}/")
    return sanitize_http_url(f"{base_url}/cve/{quote(cve_clean, safe='')}")


def format_enriched_cves_text(article: dict[str, Any]) -> str:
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


def format_pub_time(iso_str: str | None, local_tz: bool = False) -> str:
    raw = (iso_str or "").strip()
    if not raw:
        return ""
    if local_tz:
        try:
            normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            dt = datetime.fromisoformat(normalized)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone().strftime("%Y-%m-%d %H:%M")
        except Exception:
            pass
    return raw[:16].replace("T", " ")


def _format_platform_link(platform: str, url: str, label: str) -> str:
    safe_url = sanitize_http_url(url)
    if not safe_url:
        return ""
    if platform == "telegram":
        return f'<a href="{escape_html(safe_url)}">{escape_html(label)}</a>'
    if platform == "synology":
        clean_label = label.replace("|", "·").replace(">", "")
        return f"<{safe_url}|{clean_label}>"
    # discord / markdown
    return f"[{label}]({safe_url})"


def _collapse_blank_lines(text: str) -> str:
    lines = [ln.rstrip() for ln in text.splitlines()]
    joined = "\n".join(lines).strip()
    return _EXCESS_NEWLINES_RE.sub("\n\n", joined)


def _substitute_template(template_str: str, mapping: dict[str, str], *, escape_template_html: bool = False) -> str:
    base_tpl = escape_html(template_str) if escape_template_html else template_str

    def _repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in mapping:
            return mapping[key]
        return match.group(0)

    rendered = _TOKEN_RE.sub(_repl, base_tpl)
    return _collapse_blank_lines(rendered)


def render_custom_article_message(
    article: dict[str, Any],
    template_str: str,
    *,
    platform: str,
    public_base_url: str | None = None,
    branding: dict[str, str] | None = None,
) -> str:
    """Render a custom article template safely for telegram (HTML), discord (Markdown), or synology."""
    brand = branding or db.get_branding()
    brand_name = brand["brand_name"]
    bot_name = brand["effective_bot_name"]

    urgent = bool(article.get("is_urgent"))
    urgent_prefix = "🚨 [긴급]" if urgent else "🛡️"
    urgent_tag = "[긴급]" if urgent else ""
    src = article.get("source_group") or article.get("feed_name") or "보안 공지"
    feed_name = article.get("feed_name") or src
    title = article.get("title") or ""
    link = sanitize_http_url(article.get("link"))
    pub = format_pub_time(article.get("published_at"), local_tz=(platform == "synology"))
    cves = format_enriched_cves_text(article)
    asset_report = format_asset_impact_report(article.get("affected_assets") or [])
    summary = (article.get("ai_summary") or article.get("raw_summary") or "").strip()
    if len(summary) > 1000:
        summary = summary[:999].rstrip() + "…"
    keywords = (article.get("matched_keywords") or "").strip()

    base_url = _clean_base_url(public_base_url)
    feed_url = resolve_article_feed_url(article, public_base_url)
    ctx_url = resolve_article_context_deep_url(article, public_base_url)
    first_cve = resolve_first_cve_id(article)
    cve_url = sanitize_http_url(f"{base_url}/cve/{quote(first_cve, safe='')}") if (base_url and first_cve) else ""

    orig_link = _format_platform_link(platform, link, "국내 공지 원문 보기" if platform == "telegram" else "원문 공지 보기")
    feed_link = _format_platform_link(platform, feed_url, f"{brand_name} 보안 피드에서 보기")
    ctx_link = ""
    if ctx_url and ctx_url != feed_url:
        ctx_label = f"{brand_name} CVE 상세 보기" if first_cve else f"{brand_name} 자산 영향 보기"
        ctx_link = _format_platform_link(platform, ctx_url, ctx_label)

    link_lines: list[str] = []
    if orig_link:
        link_lines.append(f"🔗 {orig_link}")
    if feed_link:
        link_lines.append(f"📰 {feed_link}")
    if ctx_link:
        link_lines.append(f"📊 {ctx_link}")
    links_section = "\n".join(link_lines)

    is_tg = platform == "telegram"
    esc_fn = escape_html if is_tg else (lambda s: str(s or ""))

    if is_tg:
        asset_section = f"🎯 <b>영향 받는 내 자산 및 조치 권고</b>\n{escape_html(asset_report)}" if asset_report else ""
        cves_section = f"🔖 <b>CVE:</b> <code>{escape_html(cves)}</code>" if cves else ""
        summary_section = f"🧠 <b>요약</b>\n{escape_html(summary)}" if summary else ""
    elif platform == "discord":
        asset_section = f"🎯 **영향 받는 내 자산 및 조치 권고**\n{asset_report}" if asset_report else ""
        cves_section = f"🔖 **CVE:** `{cves}`" if cves else ""
        summary_section = f"🧠 **요약**\n{summary}" if summary else ""
    else:
        asset_section = f"🎯 [영향 받는 내 자산 및 조치 권고]\n{asset_report}" if asset_report else ""
        cves_section = f"🔖 CVE: {cves}" if cves else ""
        summary_section = f"🧠 요약\n{summary}" if summary else ""

    mapping = {
        "brand_name": esc_fn(brand_name),
        "bot_name": esc_fn(bot_name),
        "urgent_prefix": esc_fn(urgent_prefix),
        "urgent_tag": esc_fn(urgent_tag),
        "source": esc_fn(src),
        "feed_name": esc_fn(feed_name),
        "title": esc_fn(title),
        "cves": esc_fn(cves),
        "cves_section": cves_section,
        "asset_impact": esc_fn(asset_report),
        "asset_section": asset_section,
        "summary": esc_fn(summary),
        "summary_section": summary_section,
        "keywords": esc_fn(keywords),
        "published_at": esc_fn(pub),
        "original_url": esc_fn(link),
        "feed_url": esc_fn(feed_url),
        "cve_url": esc_fn(cve_url),
        "dashboard_url": esc_fn(base_url),
        "original_link": orig_link,
        "feed_link": feed_link,
        "links_section": links_section,
    }
    return _substitute_template(template_str, mapping, escape_template_html=is_tg)


def render_custom_cve_message(
    cve_data: dict[str, Any],
    template_str: str,
    *,
    platform: str,
    public_base_url: str | None = None,
    branding: dict[str, str] | None = None,
) -> str:
    """Render a custom CVE report template safely for telegram (HTML), discord (Markdown), or synology."""
    brand = branding or db.get_branding()
    brand_name = brand["brand_name"]
    bot_name = brand["effective_bot_name"]

    raw_cve_id = str(cve_data.get("cve_id") or "").strip()
    score = cve_data.get("cvss_score")
    sev = str(cve_data.get("cvss_severity") or "UNKNOWN")
    score_num_txt = f"{score:.1f}" if isinstance(score, (int, float)) else ""
    cvss_txt = f"{score:.1f} ({sev})" if isinstance(score, (int, float)) else sev
    cwe = str(cve_data.get("cwe_ids") or "").strip()
    src = str(cve_data.get("source") or "NVD").strip()
    asset_report = format_asset_impact_report(cve_data.get("affected_assets") or [])
    summary = str(cve_data.get("ai_summary") or cve_data.get("description") or "").strip()
    if len(summary) > 1200:
        summary = summary[:1199].rstrip() + "…"

    nvd_url = sanitize_http_url(cve_data.get("nvd_url")) or f"https://nvd.nist.gov/vuln/detail/{raw_cve_id}"
    base_url = _clean_base_url(public_base_url)
    cve_url = resolve_cve_deep_url(raw_cve_id, public_base_url)
    related = cve_data.get("related_articles") or []

    is_tg = platform == "telegram"
    esc_fn = escape_html if is_tg else (lambda s: str(s or ""))

    rel_items: list[str] = []
    for a in related[:5]:
        r_src = a.get("source_group") or a.get("feed_name") or "국내공지"
        r_title = a.get("title") or ""
        r_link = sanitize_http_url(a.get("link"))
        r_dt = (a.get("published_at") or "")[:10]
        if is_tg:
            if r_link:
                rel_items.append(
                    f'▶ [{escape_html(r_src)}] <a href="{escape_html(r_link)}"><b>{escape_html(r_title)}</b></a> ({escape_html(r_dt)})'
                )
            else:
                rel_items.append(f"▶ [{escape_html(r_src)}] <b>{escape_html(r_title)}</b> ({escape_html(r_dt)})")
        elif platform == "synology":
            link_txt = _format_platform_link("synology", r_link, r_title) if r_link else r_title
            rel_items.append(f"▶ [{r_src}] {link_txt} ({r_dt})")
        else:
            link_txt = f"[{r_title}]({r_link})" if r_link else r_title
            rel_items.append(f"▶ **[{r_src}]** {link_txt} `{r_dt}`")

    related_body = "\n".join(rel_items)
    if is_tg:
        asset_section = f"🎯 <b>영향 받는 내 자산 및 조치 권고</b>\n{escape_html(asset_report)}" if asset_report else ""
        related_section = f"📌 <b>국내 보호나라·KISA 관련 공지 (바로가기)</b>\n{related_body}" if related_body else ""
        summary_section = f"🧠 <b>요약</b>\n{escape_html(summary)}" if summary else ""
    elif platform == "discord":
        asset_section = f"🎯 **영향 받는 내 자산 및 조치 권고**\n{asset_report}" if asset_report else ""
        related_section = f"📌 **국내 보호나라 · KISA 공지 (바로가기)**\n{related_body}" if related_body else ""
        summary_section = f"🧠 **요약**\n{summary}" if summary else ""
    else:
        asset_section = f"🎯 [영향 받는 내 자산 및 조치 권고]\n{asset_report}" if asset_report else ""
        related_section = f"📌 [국내 보호나라·KISA 공지 바로가기]\n{related_body}" if related_body else ""
        summary_section = f"🧠 요약\n{summary}" if summary else ""

    nvd_link = _format_platform_link(platform, nvd_url, "NVD 영문 원문 보기" if is_tg else "NVD 상세 보기")
    cve_link = _format_platform_link(platform, cve_url, f"{brand_name}에서 상세/자산 영향 보기")
    link_lines = []
    if nvd_link:
        link_lines.append(f"🌐 {nvd_link}")
    if cve_link:
        link_lines.append(f"📊 {cve_link}")
    links_section = "\n".join(link_lines)

    mapping = {
        "brand_name": esc_fn(brand_name),
        "bot_name": esc_fn(bot_name),
        "cve_id": esc_fn(raw_cve_id),
        "cvss": esc_fn(cvss_txt),
        "cvss_score": esc_fn(score_num_txt),
        "cvss_severity": esc_fn(sev),
        "cwe": esc_fn(cwe),
        "source": esc_fn(src),
        "asset_impact": esc_fn(asset_report),
        "asset_section": asset_section,
        "related_articles": related_body,
        "related_section": related_section,
        "summary": esc_fn(summary),
        "summary_section": summary_section,
        "nvd_url": esc_fn(nvd_url),
        "cve_url": esc_fn(cve_url),
        "dashboard_url": esc_fn(base_url),
        "nvd_link": nvd_link,
        "cve_link": cve_link,
        "links_section": links_section,
    }
    return _substitute_template(template_str, mapping, escape_template_html=is_tg)
