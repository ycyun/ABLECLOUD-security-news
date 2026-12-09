from __future__ import annotations

import json
from typing import Any

import httpx

from app.services.asset_matcher import format_asset_impact_report, format_asset_impact_summary


def build_synology_article_text(article: dict[str, Any]) -> str:
    """Format a security advisory for Synology Chat Incoming Webhook."""
    urgent = bool(article.get("is_urgent"))
    assets = article.get("affected_assets") or []
    asset_report = format_asset_impact_report(assets)

    prefix = "🚨 [긴급]" if urgent else "🛡️"
    src = article.get("source_group") or article.get("feed_name") or "보안 공지"
    title = article.get("title") or ""
    link = article.get("link") or ""
    pub = (article.get("published_at") or "")[:16].replace("T", " ")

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
    return "\n".join(lines)


def build_synology_cve_text(cve_data: dict[str, Any]) -> str:
    cve_id = cve_data.get("cve_id") or ""
    score = cve_data.get("cvss_score")
    sev = cve_data.get("cvss_severity") or "UNKNOWN"
    score_txt = f"{score:.1f} ({sev})" if isinstance(score, (int, float)) else sev
    asset_report = format_asset_impact_report(cve_data.get("affected_assets") or [])
    summary = (cve_data.get("ai_summary") or cve_data.get("description") or "").strip()
    nvd_url = cve_data.get("nvd_url") or f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    related = cve_data.get("related_articles") or []

    lines = [f"🔍 [CVE 요약] {cve_id} | CVSS: {score_txt}"]
    if asset_report:
        lines.append(f"\n🎯 [영향 받는 내 자산 및 조치 권고]\n{asset_report}")

    if related:
        lines.append("\n📌 [국내 보호나라·KISA 공지 바로가기]")
        for a in related[:5]:
            src = a.get("source_group") or a.get("feed_name") or "국내공지"
            title = a.get("title") or ""
            link = a.get("link") or ""
            dt = (a.get("published_at") or "")[:10]
            if link:
                lines.append(f"▶ [{src}] <{link}|{title}> ({dt})")
            else:
                lines.append(f"▶ [{src}] {title} ({dt})")

    if summary:
        lines.append(f"\n🧠 요약\n{summary}")

    lines.append(f"\n🌐 NVD 원문: <{nvd_url}|NVD 상세 보기>")
    return "\n".join(lines)


async def send_synology_webhook(webhook_url: str, text: str, verify_ssl: bool = False) -> None:
    """Send a message to Synology Chat Incoming Webhook as form-urlencoded `payload=<JSON>`."""
    url = (webhook_url or "").strip()
    if not url:
        raise ValueError("Synology Chat Incoming Webhook URL을 입력해야 합니다.")

    payload_json = json.dumps({"text": text[:4000]}, ensure_ascii=False)
    async with httpx.AsyncClient(timeout=15.0, verify=verify_ssl) as client:
        resp = await client.post(
            url,
            data={"payload": payload_json},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"Synology Chat 전송 실패 (HTTP {resp.status_code}): {resp.text[:200]}")
        try:
            body = resp.json()
            if isinstance(body, dict) and body.get("success") is False:
                raise RuntimeError(f"Synology Chat API 오류: {body.get('error')}")
        except ValueError:
            pass
