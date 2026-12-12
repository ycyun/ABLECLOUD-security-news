from __future__ import annotations

import json
import logging
import re
from typing import Any

from app.database import DEFAULT_OLLAMA_PROMPT, db
from app.network_policy import OutboundPolicyError, safe_async_request, validate_outbound_url
from app.services.rpm_parser import normalize_product_name

logger = logging.getLogger(__name__)
_JSON_ARRAY_RE = re.compile(r"\[[\s\S]*\]")


def _fallback_article_summary(title: str, raw_summary: str, cve_ids: list[str] | None = None) -> str:
    """Clean deterministic fallback summary when Ollama is disabled or unreachable."""
    lines: list[str] = [f"- 공지 제목: {title}"]
    if cve_ids:
        lines.append(f"- 관련 CVE: {', '.join(cve_ids[:5])}")
    snippet = (raw_summary or "").strip()
    if snippet:
        if len(snippet) > 220:
            snippet = snippet[:219].rstrip() + "…"
        lines.append(f"- 핵심 내용: {snippet}")
    else:
        lines.append("- 권장 조치: 원문 공지 링크에서 영향 버전 및 최신 보안 패치 여부를 확인하세요.")
    return "\n".join(lines[:3])


def _fallback_cve_summary(cve_data: dict[str, Any], related_articles: list[dict[str, Any]]) -> str:
    """Structured fallback summary for a CVE when Ollama is disabled or unreachable."""
    cve_id = cve_data.get("cve_id", "")
    score = cve_data.get("cvss_score")
    severity = cve_data.get("cvss_severity") or "UNKNOWN"
    score_str = f"{score:.1f} ({severity})" if isinstance(score, (int, float)) else severity

    products = cve_data.get("affected_products") or []
    prod_labels: list[str] = []
    for p in products[:4]:
        vendor = p.get("vendor", "")
        prod = p.get("product", "")
        rng = p.get("range_label", "")
        label = f"{vendor}/{prod}".strip("/")
        if rng:
            label = f"{label} ({rng})"
        if label and label not in prod_labels:
            prod_labels.append(label)
    prod_text = ", ".join(prod_labels) if prod_labels else "공식 설명 및 참고 링크 확인 필요"

    desc = (cve_data.get("description") or "").strip()
    if len(desc) > 280:
        desc = desc[:279].rstrip() + "…"

    lines = [
        f"- [{cve_id}] 위험도(CVSS): {score_str} | 영향 제품: {prod_text}",
        f"- 취약점 설명: {desc or 'NVD 공식 설명이 아직 등록되지 않았습니다.'}",
    ]
    if related_articles:
        titles = " / ".join(a.get("title", "")[:45] for a in related_articles[:2])
        lines.append(f"- 국내 보호나라·KISA 관련 공지({len(related_articles)}건): {titles}")
    else:
        lines.append("- 권장 조치: 벤더 공식 보안 권고 및 최신 버전 패치 적용 여부를 확인하세요.")
    return "\n".join(lines)


async def list_ollama_models(base_url: str | None = None) -> dict[str, Any]:
    """Query Ollama /api/tags to verify connectivity and return installed model names."""
    url = (base_url or db.get_setting("ollama_base_url", "http://localhost:11434")).rstrip("/")
    try:
        target_url = validate_outbound_url(f"{url}/api/tags")
        resp = await safe_async_request(
            "GET",
            target_url,
            timeout=6.0,
            max_redirects=5,
            max_bytes=5 * 1024 * 1024,
        )
        resp.raise_for_status()
        data = resp.json()
        models = [m.get("name") for m in data.get("models", []) if m.get("name")]
        return {"ok": True, "url": url, "models": models, "error": ""}
    except (OutboundPolicyError, ValueError) as exc:
        return {"ok": False, "url": url, "models": [], "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "url": url, "models": [], "error": str(exc)}


async def _call_ollama(prompt: str, timeout: float = 30.0) -> str | None:
    enabled = db.get_setting("ollama_enabled", "false").lower() == "true"
    if not enabled:
        return None
    base_url = db.get_setting("ollama_base_url", "http://localhost:11434").rstrip("/")
    model = db.get_setting("ollama_model", "llama3.2").strip()
    if not base_url or not model:
        return None

    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.2, "num_predict": 320},
    }
    try:
        target_url = validate_outbound_url(f"{base_url}/api/generate")
        resp = await safe_async_request(
            "POST",
            target_url,
            timeout=timeout,
            json_body=payload,
            max_redirects=5,
            max_bytes=5 * 1024 * 1024,
        )
        resp.raise_for_status()
        data = resp.json()
        text = (data.get("response") or "").strip()
        return text or None
    except Exception as exc:
        logger.warning("Ollama summarize request failed (%s): %s", model, exc)
        return None


async def summarize_article(
    title: str,
    raw_summary: str,
    cve_ids: list[str] | None = None,
    force_ai: bool = False,
) -> tuple[str, bool]:
    """Generate a 3-line Korean summary for a security advisory.

    Returns (summary_text, used_ai).
    """
    enabled = db.get_setting("ollama_enabled", "false").lower() == "true"
    if enabled or force_ai:
        system_prompt = db.get_setting("ollama_prompt", DEFAULT_OLLAMA_PROMPT)
        cve_line = f"\n관련 CVE: {', '.join(cve_ids)}" if cve_ids else ""
        full_prompt = f"{system_prompt}\n\n[제목]\n{title}{cve_line}\n\n[내용]\n{raw_summary or '(본문 없음)'}\n\n[3줄 요약]"
        ai_text = await _call_ollama(full_prompt)
        if ai_text:
            return ai_text, True

    return _fallback_article_summary(title, raw_summary, cve_ids), False


async def summarize_cve(
    cve_data: dict[str, Any],
    related_articles: list[dict[str, Any]],
    force_ai: bool = False,
) -> tuple[str, bool]:
    """Generate a Korean summary for a specific CVE combining NVD data + Korean advisories.

    Returns (summary_text, used_ai).
    """
    enabled = db.get_setting("ollama_enabled", "false").lower() == "true"
    if enabled or force_ai:
        products_desc = ", ".join(
            f"{p.get('vendor', '')}/{p.get('product', '')} {p.get('range_label', '')}".strip()
            for p in (cve_data.get("affected_products") or [])[:8]
        )
        kor_notes = "\n".join(
            f"- {a.get('title', '')}: {(a.get('raw_summary') or '')[:180]}" for a in related_articles[:3]
        )
        prompt = (
            "당신은 한국어 사이버 보안 취약점 분석가입니다. 아래 CVE 공식 정보와 국내 공지를 바탕으로 "
            "실무자가 바로 이해할 수 있도록 한국어로 정확히 4줄 불릿(-)으로 요약하세요.\n"
            "- 1줄: 영향 제품 및 취약 버전 범위\n"
            "- 2줄: 취약점 핵심 원인 및 공격 시나리오\n"
            "- 3줄: 위험도(CVSS) 및 보안 영향\n"
            "- 4줄: 권장 패치 및 대응 조치\n"
            "불필요한 서론 없이 4줄만 간결하게 작성하세요.\n\n"
            f"CVE ID: {cve_data.get('cve_id')}\n"
            f"CVSS: {cve_data.get('cvss_score')} ({cve_data.get('cvss_severity')}) {cve_data.get('cvss_vector')}\n"
            f"CWE: {cve_data.get('cwe_ids')}\n"
            f"영향 제품: {products_desc or '미상'}\n"
            f"공식 설명: {cve_data.get('description')}\n"
            f"국내 관련 공지:\n{kor_notes or '없음'}\n\n"
            "[한국어 4줄 요약]"
        )
        ai_text = await _call_ollama(prompt)
        if ai_text:
            return ai_text, True

    return _fallback_cve_summary(cve_data, related_articles), False


def parse_ai_affected_products_json(raw_text: str) -> list[dict[str, Any]]:
    """Parse a JSON array of affected products returned by Ollama."""
    if not raw_text:
        return []
    m = _JSON_ARRAY_RE.search(raw_text)
    if not m:
        return []
    try:
        arr = json.loads(m.group(0))
    except Exception:
        return []
    if not isinstance(arr, list):
        return []

    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in arr[:15]:
        if not isinstance(item, dict):
            continue
        raw_prod = str(item.get("product") or item.get("product_display") or "").strip()
        if not raw_prod or len(raw_prod) < 2:
            continue
        norm_prod = normalize_product_name(raw_prod)
        if not norm_prod:
            continue
        s_inc = (str(item.get("versionStartIncluding") or "").strip() or None)
        e_exc = (str(item.get("versionEndExcluding") or "").strip() or None)
        e_inc = (str(item.get("versionEndIncluding") or "").strip() or None)
        fixed = str(item.get("fixed_version") or "").strip()

        parts = []
        if s_inc:
            parts.append(f">= {s_inc}")
        if e_exc:
            parts.append(f"< {e_exc}")
        elif e_inc:
            parts.append(f"<= {e_inc}")
        rng_label = " ".join(parts)

        key = (norm_prod, rng_label)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "vendor": str(item.get("vendor") or "ai").strip().lower(),
                "product": norm_prod,
                "product_display": str(item.get("product_display") or raw_prod).strip(),
                "version": "*",
                "versionStartIncluding": s_inc,
                "versionStartExcluding": None,
                "versionEndIncluding": e_inc,
                "versionEndExcluding": e_exc,
                "fixed_version": fixed,
                "range_label": rng_label,
                "source": "AI 추출",
            }
        )
    return out


async def extract_affected_products_with_ai(
    cve_id: str,
    description: str,
    related_articles: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Use Ollama to extract structured affected products & version ranges when official CPE/BoHoNaRa tables are absent."""
    enabled = db.get_setting("ollama_enabled", "false").lower() == "true"
    if not enabled:
        return []
    kor_notes = "\n".join(
        f"- {a.get('title', '')}: {(a.get('raw_summary') or '')[:220]}" for a in (related_articles or [])[:3]
    )
    prompt = (
        "You are a vulnerability metadata extractor. From the CVE description and advisory below, "
        "extract ONLY the actually VULNERABLE products and affected version ranges (ignore products explicitly marked 'not affected' or 'unaffected').\n"
        "Return ONLY a valid JSON array with objects having keys:\n"
        '[{"product": "lowercase package/product name", "product_display": "Display Name", '
        '"versionStartIncluding": "x.y.z or null", "versionEndExcluding": "x.y.z or null", '
        '"versionEndIncluding": "x.y.z or null", "fixed_version": "patched version or empty string"}]\n'
        "Do not output any explanation or markdown text outside the JSON array.\n\n"
        f"CVE: {cve_id}\n"
        f"Description: {(description or '')[:1400]}\n"
        f"Korean advisories:\n{kor_notes or 'None'}\n\nJSON:"
    )
    raw = await _call_ollama(prompt, timeout=25.0)
    if not raw:
        return []
    return parse_ai_affected_products_json(raw)
