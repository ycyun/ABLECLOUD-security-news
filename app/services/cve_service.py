from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from weakref import WeakKeyDictionary

import httpx

from app.database import (
    TRIAGE_RESOLVED_STATUSES,
    TRIAGE_VALID_STATUSES,
    db,
    utc_now_iso,
)
from app.network_policy import safe_async_request
from app.security import decrypt_secret_safe, sanitize_http_url
from app.services.advisory_parser import fetch_boho_affected_products
from app.services.asset_matcher import (
    _load_enabled_profiles,
    build_asset_impact_groups,
    format_asset_impact_report,
    is_git_commit_hash,
    is_git_cpe_entry,
    match_cve_against_assets,
    rescan_all_articles,
)
from app.services.delivery_policy import parse_retry_after_header
from app.services.filter_service import evaluate_article_urgency, is_high_or_critical_cve
from app.services.pattern_matcher import build_search_query_matcher
from app.services.rpm_parser import PRODUCT_ALIASES, normalize_product_name
from app.services.summarizer import extract_affected_products_with_ai, summarize_cve

logger = logging.getLogger(__name__)

CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVEORG_API_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
REDHAT_CVE_API_URL = "https://access.redhat.com/hydra/rest/securitydata/cve/{cve_id}.json"

NVD_MIN_INTERVAL_NO_KEY = 6.2
NVD_MIN_INTERVAL_WITH_KEY = 0.65
NVD_RETRY_BACKOFFS = (2.0, 4.0, 8.0)

_NVD_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = WeakKeyDictionary()
_NVD_LOCKS_GUARD = threading.Lock()
_NVD_LAST_REQUEST_AT: float = 0.0

_DETECTED_CVE_CACHE: dict[str, Any] = {"key": None, "items": None}
_DETECTED_CVE_CACHE_LOCK = threading.Lock()


def _get_nvd_loop_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    with _NVD_LOCKS_GUARD:
        lock = _NVD_LOCKS.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            _NVD_LOCKS[loop] = lock
        return lock


def reset_nvd_rate_limit_state() -> None:
    """Reset NVD rate-limiter state (intended for tests)."""
    global _NVD_LAST_REQUEST_AT
    with _NVD_LOCKS_GUARD:
        _NVD_LOCKS.clear()
    _NVD_LAST_REQUEST_AT = 0.0


def invalidate_detected_cves_cache() -> None:
    """Invalidate in-memory list_detected_cves cache and bump DB cache version."""
    db.bump_cve_cache_version()
    with _DETECTED_CVE_CACHE_LOCK:
        _DETECTED_CVE_CACHE["key"] = None
        _DETECTED_CVE_CACHE["items"] = None


def extract_cve_ids(text: str | None) -> list[str]:
    """Extract unique, uppercase CVE IDs preserving order."""
    if not text:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for m in CVE_REGEX.findall(text):
        cid = m.upper()
        if cid not in seen:
            seen.add(cid)
            out.append(cid)
    return out


def normalize_cve_id(raw: str) -> str:
    cleaned = (raw or "").strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cleaned):
        raise ValueError("올바른 CVE 번호 형식이 아닙니다. (예: CVE-2024-3094)")
    return cleaned


def _format_range_label(
    exact: str | None,
    start_inc: str | None,
    start_exc: str | None,
    end_inc: str | None,
    end_exc: str | None,
) -> str:
    parts: list[str] = []
    if start_inc:
        parts.append(f">= {start_inc}")
    elif start_exc:
        parts.append(f"> {start_exc}")
    if end_inc:
        parts.append(f"<= {end_inc}")
    elif end_exc:
        parts.append(f"< {end_exc}")
    if parts:
        return " ".join(parts)
    if exact and exact not in {"*", "-"}:
        return f"= {exact}"
    return ""


def parse_nvd_response(cve_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
    """Parse NIST NVD API v2.0 JSON into normalized CVE metadata."""
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return None
    cve = vulns[0].get("cve") or {}

    # Description (prefer Korean if ever available, otherwise English)
    descriptions = cve.get("descriptions") or []
    desc = ""
    for lang in ("ko", "en"):
        for d in descriptions:
            if d.get("lang") == lang and d.get("value"):
                desc = d["value"].strip()
                break
        if desc:
            break
    if not desc and descriptions:
        desc = (descriptions[0].get("value") or "").strip()

    # CVSS metrics priority: V31 Primary -> V31 -> V40 -> V30 -> V2
    metrics = cve.get("metrics") or {}
    cvss_score: float | None = None
    cvss_severity = "UNKNOWN"
    cvss_vector = ""

    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        cvss_data = chosen.get("cvssData") or {}
        score_val = cvss_data.get("baseScore")
        if score_val is not None:
            cvss_score = float(score_val)
        cvss_severity = (
            cvss_data.get("baseSeverity") or chosen.get("baseSeverity") or _severity_from_score(cvss_score)
        ).upper()
        cvss_vector = cvss_data.get("vectorString") or ""
        break

    # CWE IDs
    cwe_list: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for wd in weakness.get("description") or []:
            val = (wd.get("value") or "").strip()
            if val and val != "NVD-CWE-noinfo" and val not in cwe_list:
                cwe_list.append(val)

    # Affected products from CPE configurations
    affected_products: list[dict[str, Any]] = []
    seen_cpe: set[tuple[str, str, str]] = set()
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for cm in node.get("cpeMatch") or []:
                if not cm.get("vulnerable", True):
                    continue
                criteria = cm.get("criteria") or ""
                parts = criteria.split(":")
                if len(parts) < 6:
                    continue
                vendor = parts[3]
                product = parts[4]
                exact_ver = parts[5]
                rng_label = _format_range_label(
                    exact_ver,
                    cm.get("versionStartIncluding"),
                    cm.get("versionStartExcluding"),
                    cm.get("versionEndIncluding"),
                    cm.get("versionEndExcluding"),
                )
                key = (vendor, product, rng_label)
                if key in seen_cpe:
                    continue
                seen_cpe.add(key)
                affected_products.append(
                    {
                        "vendor": vendor,
                        "product": product,
                        "version": exact_ver,
                        "versionStartIncluding": cm.get("versionStartIncluding"),
                        "versionStartExcluding": cm.get("versionStartExcluding"),
                        "versionEndIncluding": cm.get("versionEndIncluding"),
                        "versionEndExcluding": cm.get("versionEndExcluding"),
                        "range_label": rng_label,
                    }
                )
                if len(affected_products) >= 30:
                    break

    # References
    references: list[str] = []
    for ref in cve.get("references") or []:
        url = sanitize_http_url(ref.get("url"))
        if url and url not in references:
            references.append(url)
        if len(references) >= 8:
            break

    return {
        "cve_id": (cve.get("id") or cve_id).upper(),
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
        "cvss_vector": cvss_vector,
        "cwe_ids": ", ".join(cwe_list[:5]),
        "description": desc,
        "affected_products": affected_products,
        "references": references,
        "source": "NVD API 2.0",
        "published_at": cve.get("published") or "",
    }


def parse_cveorg_response(cve_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
    """Parse MITRE CVE.org (cveawg) v5 JSON as a fallback source."""
    cna = (data.get("containers") or {}).get("cna") or {}
    if not cna:
        return None

    desc = ""
    for d in cna.get("descriptions") or []:
        if d.get("value"):
            desc = d["value"].strip()
            if (d.get("lang") or "").startswith("en"):
                break

    cvss_score: float | None = None
    cvss_severity = "UNKNOWN"
    cvss_vector = ""
    metric_sources = list(cna.get("metrics") or [])
    for adp in (data.get("containers") or {}).get("adp") or []:
        metric_sources.extend(adp.get("metrics") or [])
    for m in metric_sources:
        for key in ("cvssV3_1", "cvssV4_0", "cvssV3_0"):
            if key in m:
                block = m[key]
                if block.get("baseScore") is not None:
                    cvss_score = float(block["baseScore"])
                cvss_severity = (block.get("baseSeverity") or _severity_from_score(cvss_score)).upper()
                cvss_vector = block.get("vectorString") or ""
                break
        if cvss_score is not None:
            break

    affected_products: list[dict[str, Any]] = []
    for aff in cna.get("affected") or []:
        vendor = (aff.get("vendor") or "").strip().lower()
        product = (aff.get("product") or "").strip().lower()
        if not product:
            continue
        versions = aff.get("versions") or []
        if versions:
            for v in versions[:40]:
                if v.get("status") == "unaffected":
                    continue
                if (v.get("versionType") or "").strip().lower() == "git":
                    continue
                lt = v.get("lessThan")
                lte = v.get("lessThanOrEqual")
                ver = v.get("version")
                if any(is_git_commit_hash(x) for x in (ver, lt, lte)):
                    continue
                start_inc = ver if (lt or lte) and ver and ver not in {"0", "*", "unspecified"} else None
                exact = ver if not (lt or lte) else None
                rng = _format_range_label(exact, start_inc, None, lte, lt)
                affected_products.append(
                    {
                        "vendor": vendor,
                        "product": product,
                        "version": "*" if (lt or lte) else (ver or "*"),
                        "versionStartIncluding": start_inc,
                        "versionStartExcluding": None,
                        "versionEndIncluding": lte,
                        "versionEndExcluding": lt,
                        "range_label": rng,
                    }
                )
        else:
            affected_products.append(
                {
                    "vendor": vendor,
                    "product": product,
                    "version": "*",
                    "range_label": "",
                }
            )

    cwe_list: list[str] = []
    for pt in cna.get("problemTypes") or []:
        for d in pt.get("descriptions") or []:
            cid = d.get("cweId") or ""
            if cid and cid not in cwe_list:
                cwe_list.append(cid)

    references: list[str] = []
    for r in cna.get("references") or []:
        url = sanitize_http_url(r.get("url"))
        if url and url not in references:
            references.append(url)
        if len(references) >= 8:
            break
    published = (data.get("cveMetadata") or {}).get("datePublished") or ""

    return {
        "cve_id": cve_id.upper(),
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
        "cvss_vector": cvss_vector,
        "cwe_ids": ", ".join(cwe_list[:5]),
        "description": desc,
        "affected_products": affected_products[:30],
        "references": references,
        "source": "CVE.org (MITRE)",
        "published_at": published,
    }


def _severity_from_score(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def parse_redhat_response(cve_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
    """Parse Red Hat Security Data API JSON for verified CVSS v3 score/vector/CWE fallback."""
    if not isinstance(data, dict):
        return None
    cvss3 = data.get("cvss3") or {}
    raw_score = cvss3.get("cvss3_base_score")
    score: float | None = None
    if raw_score is not None:
        try:
            score = float(raw_score)
        except (TypeError, ValueError):
            score = None
    vector = (cvss3.get("cvss3_scoring_vector") or "").strip()
    severity = _severity_from_score(score)
    if severity == "UNKNOWN":
        rh_sev = (data.get("threat_severity") or "").strip().lower()
        sev_map = {"critical": "CRITICAL", "important": "HIGH", "moderate": "MEDIUM", "low": "LOW"}
        severity = sev_map.get(rh_sev, "UNKNOWN")
    cwe = (data.get("cwe") or "").strip()
    details = data.get("details") or []
    desc = " ".join(str(x).strip() for x in details if x).strip()
    if not desc:
        desc = (data.get("bugzilla") or {}).get("description") or ""
    if score is None and not desc and severity == "UNKNOWN":
        return None
    rh_ref = sanitize_http_url(f"https://access.redhat.com/security/cve/{cve_id.lower()}")
    return {
        "cve_id": cve_id.upper(),
        "cvss_score": score,
        "cvss_severity": severity,
        "cvss_vector": vector,
        "cwe_ids": cwe,
        "description": desc,
        "affected_products": [],
        "references": [rh_ref] if rh_ref else [],
        "source": "Red Hat Security Data",
        "published_at": data.get("public_date") or "",
    }


async def fetch_external_cve(
    cve_id: str,
    *,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any] | None:
    """Fetch CVE details from NVD API v2.0, supplementing/falling back with CVE.org (CNA+ADP)
    and Red Hat Security Data API when NVD lacks CVSS scores or affected version ranges."""
    headers = {"User-Agent": "VulnWatch-KISA-Bot/1.0"}
    nvd_key = decrypt_secret_safe(db.get_setting("nvd_api_key", "")).strip()
    if nvd_key:
        headers["apiKey"] = nvd_key

    result: dict[str, Any] | None = None
    sources_used: list[str] = []

    async def _run_queries(active_client: httpx.AsyncClient, req_headers: dict[str, str] | None) -> None:
        nonlocal result
        global _NVD_LAST_REQUEST_AT

        # 1. Try NVD API 2.0 with serialized rate-limit spacing & 429/5xx backoff retries
        has_nvd_key = bool(nvd_key)
        backoffs = NVD_RETRY_BACKOFFS
        for attempt in range(1 + len(backoffs)):
            resp: httpx.Response | None = None
            req_exc: Exception | None = None

            async with _get_nvd_loop_lock():
                min_interval = NVD_MIN_INTERVAL_WITH_KEY if has_nvd_key else NVD_MIN_INTERVAL_NO_KEY
                if _NVD_LAST_REQUEST_AT > 0:
                    elapsed = time.monotonic() - _NVD_LAST_REQUEST_AT
                    remaining = min_interval - elapsed
                    if remaining > 0:
                        await asyncio.sleep(remaining)
                try:
                    resp = await safe_async_request(
                        "GET",
                        NVD_API_URL,
                        client=active_client,
                        timeout=15.0,
                        headers=req_headers,
                        params={"cveId": cve_id},
                        max_redirects=5,
                        max_bytes=5 * 1024 * 1024,
                    )
                except Exception as exc:
                    req_exc = exc
                finally:
                    _NVD_LAST_REQUEST_AT = time.monotonic()

            if req_exc is not None:
                logger.warning("NVD lookup failed for %s: %s", cve_id, req_exc)
                break

            assert resp is not None
            if resp.status_code == 200:
                try:
                    parsed = parse_nvd_response(cve_id, resp.json())
                    if parsed:
                        result = parsed
                        sources_used.append("NVD API 2.0")
                except Exception as exc:
                    logger.warning("NVD parse failed for %s: %s", cve_id, exc)
                break

            is_rate_or_transient = (
                resp.status_code == 429
                or resp.status_code in {502, 503, 504}
                or (resp.status_code == 403 and "rate" in (getattr(resp, "text", "") or "").lower())
            )
            if is_rate_or_transient and attempt < len(backoffs):
                hdrs = getattr(resp, "headers", None)
                retry_after = parse_retry_after_header(hdrs.get("Retry-After") if hdrs else None)
                delay = max(float(backoffs[attempt]), retry_after or 0.0)
                logger.warning(
                    "NVD rate/transient status %s for %s (attempt %d/%d), retrying in %.2fs",
                    resp.status_code,
                    cve_id,
                    attempt + 1,
                    1 + len(backoffs),
                    delay,
                )
                await asyncio.sleep(delay)
                continue

            break

        # 2. Query CVE.org if NVD failed OR lacks affected_products OR lacks CVSS score
        if result is None or not result.get("affected_products") or result.get("cvss_score") is None:
            try:
                resp = await safe_async_request(
                    "GET",
                    CVEORG_API_URL.format(cve_id=cve_id),
                    client=active_client,
                    timeout=15.0,
                    headers=req_headers,
                    max_redirects=5,
                    max_bytes=5 * 1024 * 1024,
                )
                if resp.status_code == 200:
                    cveorg = parse_cveorg_response(cve_id, resp.json())
                    if cveorg:
                        if result is None:
                            result = cveorg
                            sources_used.append("CVE.org")
                        else:
                            supplemented = False
                            if not result.get("affected_products") and cveorg.get("affected_products"):
                                result["affected_products"] = cveorg["affected_products"]
                                supplemented = True
                            if result.get("cvss_score") is None and cveorg.get("cvss_score") is not None:
                                result["cvss_score"] = cveorg["cvss_score"]
                                result["cvss_severity"] = cveorg["cvss_severity"]
                                result["cvss_vector"] = cveorg["cvss_vector"]
                                supplemented = True
                            if not result.get("cwe_ids") and cveorg.get("cwe_ids"):
                                result["cwe_ids"] = cveorg["cwe_ids"]
                                supplemented = True
                            if supplemented:
                                sources_used.append("CVE.org")
            except Exception as exc:
                logger.warning("CVE.org lookup failed for %s: %s", cve_id, exc)

        # 3. Query Red Hat Security Data API if CVSS score is STILL missing (common for Linux kernel / EL9 CVEs)
        if result is None or result.get("cvss_score") is None:
            try:
                resp = await safe_async_request(
                    "GET",
                    REDHAT_CVE_API_URL.format(cve_id=cve_id),
                    client=active_client,
                    timeout=15.0,
                    headers=req_headers,
                    max_redirects=5,
                    max_bytes=5 * 1024 * 1024,
                )
                if resp.status_code == 200:
                    rh = parse_redhat_response(cve_id, resp.json())
                    if rh:
                        if result is None:
                            result = rh
                            sources_used.append("Red Hat")
                        else:
                            supplemented = False
                            if result.get("cvss_score") is None and rh.get("cvss_score") is not None:
                                result["cvss_score"] = rh["cvss_score"]
                                result["cvss_severity"] = rh["cvss_severity"]
                                result["cvss_vector"] = rh["cvss_vector"]
                                supplemented = True
                            elif result.get("cvss_severity") == "UNKNOWN" and rh.get("cvss_severity") != "UNKNOWN":
                                result["cvss_severity"] = rh["cvss_severity"]
                                supplemented = True
                            if not result.get("cwe_ids") and rh.get("cwe_ids"):
                                result["cwe_ids"] = rh["cwe_ids"]
                                supplemented = True
                            if supplemented:
                                sources_used.append("Red Hat")
            except Exception as exc:
                logger.warning("Red Hat CVE lookup failed for %s: %s", cve_id, exc)

    if client is not None:
        await _run_queries(client, headers)
    else:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False, headers=headers) as owned_client:
            await _run_queries(owned_client, None)

    if result and sources_used:
        result["source"] = " + ".join(sources_used)
    return result


def get_related_articles(cve_id: str) -> list[dict[str, Any]]:
    """Find locally collected 보호나라/KNVD/KISA articles mentioning the CVE."""
    like_pat = f"%{cve_id}%"
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT a.id, a.title, a.link, a.raw_summary, a.published_at, a.is_urgent,
                   f.name AS feed_name, f.source_group
            FROM articles a
            JOIN feeds f ON f.id = a.feed_id
            WHERE a.cve_ids LIKE ? OR UPPER(a.title) LIKE ? OR UPPER(a.raw_summary) LIKE ?
            ORDER BY a.published_at DESC
            LIMIT 20
            """,
            (like_pat, like_pat, like_pat),
        ).fetchall()
        return [dict(r) for r in rows]


def _get_cached_cve(cve_id: str) -> dict[str, Any] | None:
    with db.connection() as conn:
        row = conn.execute("SELECT * FROM cve_cache WHERE cve_id = ?", (cve_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["affected_products"] = [
            p for p in db.parse_json_field(d.pop("affected_products_json", "[]"), []) if not is_git_cpe_entry(p)
        ]
        d["references"] = [
            u for u in (sanitize_http_url(item) for item in db.parse_json_field(d.pop("references_json", "[]"), [])) if u
        ]
        return d


def _save_cve_cache(cve_data: dict[str, Any]) -> None:
    now = utc_now_iso()
    with db.connection() as conn:
        conn.execute(
            """
            INSERT INTO cve_cache (
                cve_id, cvss_score, cvss_severity, cvss_vector, cwe_ids,
                description, affected_products_json, references_json,
                ai_summary, source, published_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                cvss_score = excluded.cvss_score,
                cvss_severity = excluded.cvss_severity,
                cvss_vector = excluded.cvss_vector,
                cwe_ids = excluded.cwe_ids,
                description = excluded.description,
                affected_products_json = excluded.affected_products_json,
                references_json = excluded.references_json,
                ai_summary = excluded.ai_summary,
                source = excluded.source,
                published_at = excluded.published_at,
                updated_at = excluded.updated_at
            """,
            (
                cve_data["cve_id"],
                cve_data.get("cvss_score"),
                cve_data.get("cvss_severity", "UNKNOWN"),
                cve_data.get("cvss_vector", ""),
                cve_data.get("cwe_ids", ""),
                cve_data.get("description", ""),
                json.dumps(cve_data.get("affected_products") or [], ensure_ascii=False),
                json.dumps(cve_data.get("references") or [], ensure_ascii=False),
                cve_data.get("ai_summary", ""),
                cve_data.get("source", ""),
                cve_data.get("published_at", ""),
                now,
            ),
        )
    invalidate_detected_cves_cache()


def _is_cache_fresh(updated_at: str, ttl_hours: int = 24) -> bool:
    try:
        dt = datetime.fromisoformat(updated_at)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - dt < timedelta(hours=ttl_hours)
    except Exception:
        return False


def _merge_affected_products(*product_lists: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge affected_products from BoHoNaRa table, NVD CPE, CVE.org, and AI without duplicates,
    preferring entries that carry an explicit fixed_version."""
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for plist in product_lists:
        for p in plist or []:
            raw_prod = (p.get("product") or "").strip().lower()
            if not raw_prod:
                continue
            norm = normalize_product_name(raw_prod.replace("_", "-"))
            rng = (p.get("range_label") or "").strip()
            key = (norm, rng)
            if key not in by_key:
                order.append(key)
                by_key[key] = p
            elif not by_key[key].get("fixed_version") and p.get("fixed_version"):
                by_key[key] = {**by_key[key], "fixed_version": p["fixed_version"], "product_display": p.get("product_display") or by_key[key].get("product_display")}
    return [by_key[k] for k in order][:40]


async def _enrich_affected_products(
    cve_id: str,
    cve_data: dict[str, Any],
    related_articles: list[dict[str, Any]],
) -> None:
    """Enrich affected_products from BoHoNaRa official table first, then Ollama AI fallback if still empty."""
    existing = cve_data.get("affected_products") or []
    sources = [s.strip() for s in (cve_data.get("source") or "").split("+") if s.strip()]

    # 1. BoHoNaRa "영향을 받는 제품 및 해결 방안" HTML table (exact Korean fixed_version + ranges!)
    boho_products = await fetch_boho_affected_products(cve_id, related_articles)
    if boho_products:
        existing = _merge_affected_products(boho_products, existing)
        if "보호나라 표" not in sources:
            sources.append("보호나라 표")

    # 2. If BOTH NVD/CVE.org and BoHoNaRa table had no structured products, ask Ollama AI to extract JSON
    if not existing:
        ai_products = await extract_affected_products_with_ai(
            cve_id,
            cve_data.get("description") or "",
            related_articles=related_articles,
        )
        if ai_products:
            existing = ai_products
            if "AI 추출" not in sources:
                sources.append("AI 추출")

    cve_data["affected_products"] = existing
    if sources:
        cve_data["source"] = " + ".join(sources)


async def lookup_and_summarize_cve(raw_cve_id: str, refresh: bool = False) -> dict[str, Any]:
    """Retrieve CVE metadata (NVD + CVE.org + Red Hat + BoHoNaRa table + AI fallback), match assets, and summarize."""
    cve_id = normalize_cve_id(raw_cve_id)
    related_articles = get_related_articles(cve_id)

    cached = _get_cached_cve(cve_id)
    cve_data: dict[str, Any] | None = None
    used_cache = False

    if cached and not refresh and _is_cache_fresh(cached.get("updated_at", "")):
        cve_data = cached
        if cve_data.get("ai_summary"):
            used_cache = True
        else:
            if not cve_data.get("affected_products"):
                await _enrich_affected_products(cve_id, cve_data, related_articles)
            summary_text, used_ai = await summarize_cve(cve_data, related_articles, force_ai=False)
            cve_data["ai_summary"] = summary_text
            cve_data["used_ai"] = used_ai
            cve_data["updated_at"] = utc_now_iso()
            _save_cve_cache(cve_data)
    else:
        cve_data = await fetch_external_cve(cve_id)
        if not cve_data:
            if cached:
                cve_data = cached
            elif related_articles:
                cve_data = {
                    "cve_id": cve_id,
                    "cvss_score": None,
                    "cvss_severity": "UNKNOWN",
                    "cvss_vector": "",
                    "cwe_ids": "",
                    "description": related_articles[0].get("raw_summary") or related_articles[0].get("title") or "",
                    "affected_products": [],
                    "references": [u for u in (sanitize_http_url(a.get("link")) for a in related_articles) if u][:5],
                    "source": "로컬 국내 공지",
                    "published_at": related_articles[0].get("published_at") or "",
                }
            else:
                raise LookupError(f"{cve_id} 정보를 NVD, CVE.org 및 국내 공지에서 찾을 수 없습니다.")

        await _enrich_affected_products(cve_id, cve_data, related_articles)
        summary_text, used_ai = await summarize_cve(cve_data, related_articles, force_ai=refresh)
        cve_data["ai_summary"] = summary_text
        cve_data["used_ai"] = used_ai
        cve_data["updated_at"] = utc_now_iso()
        _save_cve_cache(cve_data)

    # Always compute live asset impact & grouped update guidance against current rpm -qa profiles
    affected_assets = match_cve_against_assets(cve_data, related_articles=related_articles)

    triage_rows: dict[str, dict[str, Any]] = {}
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT asset_tag, status, note, updated_by, updated_at FROM cve_asset_triage WHERE cve_id = ?",
            (cve_id,),
        ).fetchall()
        for r in rows:
            st = r["status"] if r["status"] in TRIAGE_VALID_STATUSES else "open"
            triage_rows[r["asset_tag"]] = {
                "status": st,
                "note": r["note"] or "",
                "updated_by": r["updated_by"] or "",
                "updated_at": r["updated_at"] or "",
            }

    triage_by_tag: dict[str, dict[str, Any]] = {}
    unresolved_count = 0
    resolved_count = 0
    for asset_item in affected_assets:
        tag = asset_item.get("tag", "")
        tinfo = dict(triage_rows.get(tag) or {"status": "open", "note": "", "updated_by": "", "updated_at": ""})
        asset_item["triage"] = tinfo
        asset_item["triage_status"] = tinfo["status"]
        if tag:
            triage_by_tag[tag] = tinfo
            if tinfo["status"] in TRIAGE_RESOLVED_STATUSES:
                resolved_count += 1
            else:
                unresolved_count += 1

    asset_impact_groups = build_asset_impact_groups(affected_assets)
    asset_impact_report = format_asset_impact_report(affected_assets)

    return {
        **cve_data,
        "related_articles": related_articles,
        "affected_assets": affected_assets,
        "asset_impact_groups": asset_impact_groups,
        "asset_impact_report": asset_impact_report,
        "triage_by_tag": triage_by_tag,
        "unresolved_count": unresolved_count,
        "resolved_count": resolved_count,
        "from_cache": used_cache,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def _infer_packages_from_title(title: str) -> list[str]:
    """Quick heuristic to infer well-known product names from advisory titles for uncached CVEs."""
    low = (title or "").lower()
    if not low:
        return []
    found: list[str] = []
    for prod, terms in PRODUCT_ALIASES.items():
        if any(t in low for t in terms):
            found.append(prod)
            if len(found) >= 3:
                break
    return found


def _get_cve_list_fingerprint(conn: Any) -> tuple[Any, ...]:
    row = conn.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM articles WHERE cve_ids != '') AS art_cnt,
            (SELECT COALESCE(MAX(id), 0) FROM articles) AS art_max_id,
            (SELECT COALESCE(SUM(is_urgent), 0) FROM articles) AS art_urgent_sum,
            (SELECT COALESCE(MAX(fetched_at), '') FROM articles) AS art_max_fetched,
            (SELECT COUNT(*) FROM cve_cache) AS cve_cnt,
            (SELECT COALESCE(MAX(updated_at), '') FROM cve_cache) AS cve_max_upd,
            (SELECT COUNT(*) FROM asset_profiles) AS prof_cnt,
            (SELECT COALESCE(SUM(enabled), 0) FROM asset_profiles) AS prof_en_sum,
            (SELECT COALESCE(MAX(updated_at), '') FROM asset_profiles) AS prof_max_upd,
            (SELECT COUNT(*) FROM asset_packages) AS pkg_cnt,
            (SELECT COUNT(*) FROM cve_asset_triage) AS tri_cnt,
            (SELECT COALESCE(MAX(updated_at), '') FROM cve_asset_triage) AS tri_max_upd,
            (SELECT COALESCE(value, 'true') FROM app_settings WHERE key = 'urgent_require_asset_match') AS urgent_req_asset
        """
    ).fetchone()
    return tuple(row) if row is not None else ()


def _copy_cve_item(item: dict[str, Any]) -> dict[str, Any]:
    return {
        **item,
        "source_groups": list(item.get("source_groups") or []),
        "affected_tags": list(item.get("affected_tags") or []),
        "affected_packages": list(item.get("affected_packages") or []),
        "triage_by_tag": {k: dict(v) for k, v in (item.get("triage_by_tag") or {}).items()},
        "unresolved_tags": list(item.get("unresolved_tags") or []),
        "resolved_tags": list(item.get("resolved_tags") or []),
    }


def list_detected_cves(
    limit: int = 50,
    search: str = "",
    asset_tag: str = "",
    asset_impacted_only: bool = False,
    *,
    severity: str = "",
    triage: str = "",
    hide_resolved: bool = False,
    sort: str = "latest",
    offset: int = 0,
    return_total: bool = False,
) -> list[dict[str, Any]] | tuple[list[dict[str, Any]], int]:
    """Aggregate all CVEs extracted from locally collected advisories + cached CVE lookups,
    evaluating precision version-range asset impacts and triage statuses for cached CVEs."""
    base_items: list[dict[str, Any]] | None = None

    with db.connection() as conn:
        fingerprint = _get_cve_list_fingerprint(conn)
        cache_key = (str(db.db_path), db.get_cve_cache_version(), fingerprint)
        with _DETECTED_CVE_CACHE_LOCK:
            if _DETECTED_CVE_CACHE["key"] == cache_key and _DETECTED_CVE_CACHE["items"] is not None:
                base_items = _DETECTED_CVE_CACHE["items"]

        if base_items is None:
            req_row = conn.execute(
                "SELECT value FROM app_settings WHERE key = 'urgent_require_asset_match'"
            ).fetchone()
            require_asset_match = (req_row["value"] if req_row else "true").lower() == "true"
            rows = conn.execute(
                """
                SELECT a.id, a.title, a.link, a.raw_summary, a.published_at, a.cve_ids, a.is_urgent,
                       a.affected_assets_json, f.name AS feed_name, f.source_group
                FROM articles a
                JOIN feeds f ON f.id = a.feed_id
                WHERE a.cve_ids != ''
                ORDER BY a.published_at DESC
                """
            ).fetchall()
            cache_rows = conn.execute("SELECT * FROM cve_cache").fetchall()
            triage_db_rows = conn.execute(
                "SELECT cve_id, asset_tag, status, note, updated_by, updated_at FROM cve_asset_triage"
            ).fetchall()
        else:
            rows = []
            cache_rows = []
            triage_db_rows = []

    if base_items is None:
        grouped: dict[str, dict[str, Any]] = {}
        related_by_cve: dict[str, list[dict[str, Any]]] = {}

        for row in rows:
            cves = [c.strip().upper() for c in (row["cve_ids"] or "").split(",") if c.strip()]
            assets = db.parse_json_field(row["affected_assets_json"], [])
            asset_tags = [a.get("tag") for a in assets if a.get("tag")]
            asset_pkgs = [
                m.get("product") or m.get("package_name")
                for a in assets
                for m in (a.get("matches") or [])
                if (m.get("product") or m.get("package_name"))
            ]
            if not asset_pkgs:
                asset_pkgs = _infer_packages_from_title(row["title"])
            art_dict = dict(row)
            for cid in cves:
                related_by_cve.setdefault(cid, []).append(art_dict)
                if cid not in grouped:
                    grouped[cid] = {
                        "cve_id": cid,
                        "article_count": 0,
                        "latest_published_at": row["published_at"],
                        "latest_title": row["title"],
                        "source_groups": [],
                        "affected_tags": [],
                        "affected_packages": [],
                        "is_urgent": bool(row["is_urgent"]),
                        "cvss_score": None,
                        "cvss_severity": "UNKNOWN",
                        "has_summary": False,
                    }
                item = grouped[cid]
                item["article_count"] += 1
                if row["source_group"] not in item["source_groups"]:
                    item["source_groups"].append(row["source_group"])
                for t in asset_tags:
                    if t not in item["affected_tags"]:
                        item["affected_tags"].append(t)
                for p in asset_pkgs:
                    if p and p not in item["affected_packages"]:
                        item["affected_packages"].append(p)
                if row["is_urgent"]:
                    item["is_urgent"] = True

        profiles = _load_enabled_profiles()
        for cr in cache_rows:
            cid = cr["cve_id"]
            cached_dict = dict(cr)
            cached_dict["affected_products"] = [
                p for p in db.parse_json_field(cached_dict.get("affected_products_json"), []) if not is_git_cpe_entry(p)
            ]

            # Precision live match against current rpm -qa profiles
            live_impacts = match_cve_against_assets(
                cached_dict,
                related_articles=related_by_cve.get(cid, []),
                profiles=profiles,
            )
            live_tags = [a["tag"] for a in live_impacts if a.get("tag")]

            # Build concise affected package list from matched assets + NVD/CVE.org CPEs
            pkg_names: list[str] = []
            for a in live_impacts:
                for m in a.get("matches") or []:
                    p = m.get("product") or m.get("package_name") or ""
                    if p and p not in pkg_names:
                        pkg_names.append(p)
            for cpe in cached_dict["affected_products"]:
                raw_p = (cpe.get("product") or "").strip().lower()
                raw_v = (cpe.get("vendor") or "").strip().lower()
                if not raw_p:
                    continue
                if raw_p == "linux_kernel" or (raw_p == "linux" and raw_v in {"linux", "linux_kernel", ""}):
                    norm_p = "kernel"
                elif raw_p == "http_server" and raw_v == "apache":
                    norm_p = "httpd"
                else:
                    norm_p = normalize_product_name(raw_p.replace("_", "-"))
                if norm_p and norm_p not in pkg_names:
                    pkg_names.append(norm_p)
            if not pkg_names:
                pkg_names = _infer_packages_from_title(cr["description"] or "")

            high_cvss = is_high_or_critical_cve(cached_dict)
            if cid not in grouped:
                grouped[cid] = {
                    "cve_id": cid,
                    "article_count": 0,
                    "latest_published_at": cr["published_at"] or cr["updated_at"],
                    "latest_title": (cr["description"] or "직접 조회된 CVE")[:90],
                    "source_groups": [cr["source"] or "NVD/CVE"],
                    "affected_tags": live_tags,
                    "affected_packages": pkg_names[:6],
                    "is_urgent": evaluate_article_urgency(
                        has_urgent_keyword=False,
                        has_high_cvss=high_cvss,
                        affected_assets=live_impacts,
                        require_asset_match=require_asset_match,
                    ),
                    "cvss_score": cr["cvss_score"],
                    "cvss_severity": cr["cvss_severity"] or "UNKNOWN",
                    "has_summary": bool(cr["ai_summary"]),
                }
            else:
                grouped[cid]["cvss_score"] = cr["cvss_score"]
                grouped[cid]["cvss_severity"] = cr["cvss_severity"] or "UNKNOWN"
                grouped[cid]["has_summary"] = bool(cr["ai_summary"])
                grouped[cid]["affected_tags"] = live_tags
                if require_asset_match and not live_tags:
                    grouped[cid]["is_urgent"] = False
                elif high_cvss and (bool(live_tags) or not require_asset_match):
                    grouped[cid]["is_urgent"] = True
                if pkg_names:
                    grouped[cid]["affected_packages"] = pkg_names[:6]

        triage_map: dict[tuple[str, str], dict[str, Any]] = {}
        for tr in triage_db_rows:
            st = tr["status"] if tr["status"] in TRIAGE_VALID_STATUSES else "open"
            triage_map[((tr["cve_id"] or "").upper(), tr["asset_tag"])] = {
                "status": st,
                "note": tr["note"] or "",
                "updated_by": tr["updated_by"] or "",
                "updated_at": tr["updated_at"] or "",
            }

        for cid, item in grouped.items():
            triage_by_tag: dict[str, dict[str, Any]] = {}
            unresolved_tags: list[str] = []
            resolved_tags: list[str] = []
            has_in_progress = False

            for tag in item["affected_tags"]:
                tinfo = triage_map.get((cid.upper(), tag))
                entry = (
                    dict(tinfo)
                    if tinfo
                    else {"status": "open", "note": "", "updated_by": "", "updated_at": ""}
                )
                triage_by_tag[tag] = entry
                st = entry["status"]
                if st in TRIAGE_RESOLVED_STATUSES:
                    resolved_tags.append(tag)
                else:
                    unresolved_tags.append(tag)
                    if st == "in_progress":
                        has_in_progress = True

            if item["affected_tags"]:
                if not unresolved_tags:
                    triage_status = "resolved"
                elif resolved_tags:
                    triage_status = "partial"
                elif has_in_progress:
                    triage_status = "in_progress"
                else:
                    triage_status = "open"
            else:
                triage_status = "none"

            item["triage_by_tag"] = triage_by_tag
            item["unresolved_tags"] = unresolved_tags
            item["resolved_tags"] = resolved_tags
            item["unresolved_count"] = len(unresolved_tags)
            item["resolved_count"] = len(resolved_tags)
            item["triage_status"] = triage_status

        base_items = list(grouped.values())
        with _DETECTED_CVE_CACHE_LOCK:
            _DETECTED_CVE_CACHE["key"] = cache_key
            _DETECTED_CVE_CACHE["items"] = base_items

    items = base_items
    if asset_impacted_only:
        items = [it for it in items if it["affected_tags"]]
    if asset_tag.strip():
        raw_tag = asset_tag.strip()
        if "*" in raw_tag or "?" in raw_tag or (len(raw_tag) >= 2 and raw_tag.startswith("/") and raw_tag.endswith("/")):
            tag_matcher = build_search_query_matcher(raw_tag)
            items = [it for it in items if tag_matcher(it["affected_tags"], ())]
        else:
            target_lower = raw_tag.lower()
            items = [it for it in items if any(t.lower() == target_lower for t in it["affected_tags"])]
    if severity.strip():
        sev_upper = severity.strip().upper()
        items = [it for it in items if (it.get("cvss_severity") or "UNKNOWN").upper() == sev_upper]
    if triage.strip():
        tri = triage.strip().lower()
        if tri == "unresolved":
            items = [it for it in items if it["unresolved_count"] > 0]
        elif tri == "resolved":
            items = [it for it in items if len(it["affected_tags"]) > 0 and it["unresolved_count"] == 0]
        elif tri in TRIAGE_VALID_STATUSES:
            items = [
                it
                for it in items
                if any(v.get("status") == tri for v in it["triage_by_tag"].values())
            ]
    if hide_resolved:
        items = [it for it in items if not (len(it["affected_tags"]) > 0 and it["unresolved_count"] == 0)]
    if search.strip():
        search_matcher = build_search_query_matcher(search)
        items = [
            it
            for it in items
            if search_matcher(
                (it["cve_id"], *it["affected_tags"], *it["affected_packages"]),
                (it.get("latest_title") or "",),
            )
        ]

    items = list(items)
    items.sort(key=lambda x: (x["article_count"] > 0, x["latest_published_at"] or ""), reverse=True)
    if sort == "cvss_desc":
        items.sort(
            key=lambda x: (
                x["cvss_score"] is not None,
                x["cvss_score"] if x["cvss_score"] is not None else -1.0,
                x["latest_published_at"] or "",
            ),
            reverse=True,
        )
    elif sort == "cvss_asc":
        items.sort(
            key=lambda x: (
                x["cvss_score"] is None,
                x["cvss_score"] if x["cvss_score"] is not None else 0.0,
            )
        )
    elif sort == "unresolved_desc":
        items.sort(
            key=lambda x: (
                x["unresolved_count"],
                x["cvss_score"] if x["cvss_score"] is not None else -1.0,
                x["latest_published_at"] or "",
            ),
            reverse=True,
        )

    total = len(items)
    safe_offset = max(0, int(offset or 0))
    safe_limit = max(0, int(limit or 0))
    sliced = [_copy_cve_item(it) for it in items[safe_offset : safe_offset + safe_limit]]
    if return_total:
        return sliced, total
    return sliced


def count_impacted_cves_with_triage() -> dict[str, Any]:
    """Return impacted CVE and triage-pair statistics broken down by tag and overall resolution status."""
    all_cves = list_detected_cves(limit=10000)
    total_detected_cves = len(all_cves)
    critical_cves = 0
    high_cves = 0
    total_by_tag: dict[str, int] = {}
    unresolved_by_tag: dict[str, int] = {}
    resolved_by_tag: dict[str, int] = {}
    total_impacted_cves = 0
    unresolved_impacted_cves = 0
    resolved_impacted_cves = 0
    unresolved_triage_pairs = 0
    resolved_triage_pairs = 0

    for item in all_cves:
        sev = (item.get("cvss_severity") or "").upper()
        if sev == "CRITICAL":
            critical_cves += 1
        elif sev == "HIGH":
            high_cves += 1
        tags = item.get("affected_tags") or []
        if not tags:
            continue
        total_impacted_cves += 1
        unres_tags = item.get("unresolved_tags") or []
        res_tags = item.get("resolved_tags") or []
        if unres_tags:
            unresolved_impacted_cves += 1
        else:
            resolved_impacted_cves += 1
        unresolved_triage_pairs += len(unres_tags)
        resolved_triage_pairs += len(res_tags)

        for t in tags:
            total_by_tag[t] = total_by_tag.get(t, 0) + 1
        for t in unres_tags:
            unresolved_by_tag[t] = unresolved_by_tag.get(t, 0) + 1
        for t in res_tags:
            resolved_by_tag[t] = resolved_by_tag.get(t, 0) + 1

    return {
        "total_detected_cves": total_detected_cves,
        "critical_cves": critical_cves,
        "high_cves": high_cves,
        "total_by_tag": total_by_tag,
        "unresolved_by_tag": unresolved_by_tag,
        "resolved_by_tag": resolved_by_tag,
        "total_impacted_cves": total_impacted_cves,
        "unresolved_impacted_cves": unresolved_impacted_cves,
        "resolved_impacted_cves": resolved_impacted_cves,
        "unresolved_triage_pairs": unresolved_triage_pairs,
        "resolved_triage_pairs": resolved_triage_pairs,
    }


def count_impacted_cves_by_tag() -> tuple[dict[str, int], int]:
    """Return ({tag: impacted_cve_count}, total_unique_impacted_cves)."""
    stats = count_impacted_cves_with_triage()
    return stats["total_by_tag"], stats["total_impacted_cves"]


async def lookup_cve_metadata_only(raw_cve_id: str, refresh: bool = False) -> dict[str, Any]:
    """Fetch and cache CVSS + affected products metadata from NVD/CVE.org/BoHoNaRa table without invoking Ollama summary."""
    cve_id = normalize_cve_id(raw_cve_id)
    cached = _get_cached_cve(cve_id)
    if cached and not refresh and cached.get("cvss_severity") not in {None, "", "UNKNOWN"} and cached.get("affected_products"):
        return cached

    external = await fetch_external_cve(cve_id)
    if not external:
        if cached:
            return cached
        raise LookupError(f"{cve_id} 외부 메타데이터를 찾을 수 없습니다.")

    related_articles = get_related_articles(cve_id)
    await _enrich_affected_products(cve_id, external, related_articles)

    # Preserve existing AI summary if already generated
    external["ai_summary"] = (cached or {}).get("ai_summary", "")
    external["updated_at"] = utc_now_iso()
    _save_cve_cache(external)
    return external


class CveBatchManager:
    """Manages background batch CVSS lookup and batch summarization jobs with live progress."""

    def __init__(self) -> None:
        self._task: asyncio.Task[Any] | None = None
        self._cancel_requested: bool = False
        self._state: dict[str, Any] = {
            "running": False,
            "mode": "",
            "total": 0,
            "processed": 0,
            "succeeded": 0,
            "failed": 0,
            "skipped": 0,
            "current_cve": "",
            "started_at": "",
            "finished_at": "",
            "last_error": "",
        }

    def get_status(self) -> dict[str, Any]:
        return dict(self._state)

    def cancel(self) -> dict[str, Any]:
        if self._state["running"]:
            self._cancel_requested = True
            if self._task and not self._task.done():
                self._task.cancel()
        return self.get_status()

    def _collect_targets(
        self,
        mode: str,
        force: bool,
        limit: int,
        cve_ids: list[str] | None,
        date_from: str = "",
        date_to: str = "",
    ) -> list[str]:
        if cve_ids:
            out: list[str] = []
            for raw in cve_ids[:limit]:
                try:
                    cid = normalize_cve_id(raw)
                    if cid not in out:
                        out.append(cid)
                except ValueError:
                    continue
            return out

        detected = list_detected_cves(limit=max(limit, 1000))
        d_from = (date_from or "").strip()[:10]
        d_to = (date_to or "").strip()[:10]

        targets: list[str] = []
        for item in detected:
            if d_from or d_to:
                pub_day = (item.get("latest_published_at") or "")[:10]
                if not pub_day:
                    continue
                if d_from and pub_day < d_from:
                    continue
                if d_to and pub_day > d_to:
                    continue

            cid = item["cve_id"]
            if force:
                targets.append(cid)
            elif mode == "cvss":
                if item.get("cvss_score") is None or item.get("cvss_severity") in {None, "", "UNKNOWN"}:
                    targets.append(cid)
            elif mode == "summarize":
                if not item.get("has_summary"):
                    targets.append(cid)
            if len(targets) >= limit:
                break
        return targets

    def start(
        self,
        mode: str,
        force: bool = False,
        limit: int = 200,
        cve_ids: list[str] | None = None,
        date_from: str = "",
        date_to: str = "",
        delay_seconds: float | None = None,
    ) -> dict[str, Any]:
        if self._state["running"] and self._task and not self._task.done():
            raise RuntimeError("이미 CVE 일괄 작업이 실행 중입니다.")

        targets = self._collect_targets(
            mode=mode,
            force=force,
            limit=limit,
            cve_ids=cve_ids,
            date_from=date_from,
            date_to=date_to,
        )
        self._cancel_requested = False
        now = utc_now_iso()
        self._state = {
            "running": bool(targets),
            "mode": mode,
            "total": len(targets),
            "processed": 0,
            "succeeded": 0,
            "failed": 0,
            "skipped": 0,
            "current_cve": "",
            "started_at": now,
            "finished_at": "" if targets else now,
            "last_error": "",
        }
        if not targets:
            return self.get_status()

        if delay_seconds is None:
            has_nvd_key = bool(decrypt_secret_safe(db.get_setting("nvd_api_key", "")).strip())
            delay_seconds = NVD_MIN_INTERVAL_WITH_KEY if has_nvd_key else NVD_MIN_INTERVAL_NO_KEY

        self._task = asyncio.create_task(self._run(mode, targets, force, delay_seconds))
        return self.get_status()

    async def _run(self, mode: str, targets: list[str], force: bool, delay_seconds: float) -> None:
        try:
            for idx, cid in enumerate(targets):
                if self._cancel_requested:
                    break
                self._state["current_cve"] = cid
                try:
                    if mode == "cvss":
                        await lookup_cve_metadata_only(cid, refresh=force)
                    else:
                        await lookup_and_summarize_cve(cid, refresh=force)
                    self._state["succeeded"] += 1
                except Exception as exc:
                    self._state["failed"] += 1
                    self._state["last_error"] = f"{cid}: {exc}"[:300]
                    logger.warning("Batch CVE %s failed for %s: %s", mode, cid, exc)
                finally:
                    self._state["processed"] += 1

                if idx < len(targets) - 1 and delay_seconds > 0 and not self._cancel_requested:
                    await asyncio.sleep(delay_seconds)
        except asyncio.CancelledError:
            self._state["last_error"] = "사용자에 의해 작업이 중지되었습니다."
        finally:
            if self._state.get("succeeded", 0) > 0:
                try:
                    await asyncio.to_thread(rescan_all_articles)
                except Exception as exc:
                    logger.warning("Post-batch article rescan failed: %s", exc)
            self._state["running"] = False
            self._state["current_cve"] = ""
            self._state["finished_at"] = utc_now_iso()


cve_batch_manager = CveBatchManager()
