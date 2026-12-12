from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Any
from urllib.parse import urlparse

from app.database import DEFAULT_OLLAMA_PROMPT, db, utc_now_iso
from app.network_policy import OutboundPolicyError, safe_async_request, validate_outbound_url
from app.security import decrypt_secret_safe, redact_sensitive_urls
from app.services.delivery_policy import parse_retry_after_header
from app.services.rpm_parser import normalize_product_name

logger = logging.getLogger(__name__)
_JSON_ARRAY_RE = re.compile(r"\[[\s\S]*\]")
_GEMINI_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_THINK_BLOCK_RE = re.compile(r"<think>[\s\S]*?</think>", re.IGNORECASE)
_UNCLOSED_THINK_RE = re.compile(r"<think>[\s\S]*$", re.IGNORECASE)
_AI_HTTP_USER_AGENT = "Mozilla/5.0 (compatible; VulnWatchBot/1.1)"

VALID_AI_PROVIDERS: tuple[str, ...] = ("openai", "google", "openai_compatible", "ollama")
PROVIDER_DEFAULT_BASE_URLS: dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "google": "https://generativelanguage.googleapis.com/v1beta",
    "openai_compatible": "",
    "ollama": "http://localhost:11434",
}

AI_PROFILE_COOLDOWN_SEC = 60.0
AI_PROFILE_MAX_COOLDOWN_SEC = 300.0

_COOLDOWN_LOCK = threading.Lock()
_PROFILE_COOLDOWNS: dict[int, float] = {}

_OPENAI_NON_CHAT_PREFIXES = (
    "whisper",
    "tts-",
    "dall-e",
    "text-embedding",
    "embedding",
    "omni-moderation",
    "text-moderation",
    "babbage",
    "davinci",
)
_OPENAI_REASONING_PREFIXES = ("o1", "o3", "o4", "gpt-5")


class AiProviderCallError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        is_rate_limit: bool = False,
        retry_after_sec: float | None = None,
    ) -> None:
        super().__init__(message)
        self.is_rate_limit = is_rate_limit
        self.retry_after_sec = retry_after_sec


def reset_ai_profile_cooldowns(profile_id: int | None = None) -> None:
    """Clear in-memory cooldown entries for one or all AI profiles."""
    with _COOLDOWN_LOCK:
        if profile_id is None:
            _PROFILE_COOLDOWNS.clear()
        else:
            _PROFILE_COOLDOWNS.pop(int(profile_id), None)


def get_profile_cooldown_remaining(profile_id: int) -> int:
    """Return remaining cooldown seconds (0 if not in cooldown)."""
    pid = int(profile_id or 0)
    if pid <= 0:
        return 0
    now_mono = time.monotonic()
    with _COOLDOWN_LOCK:
        until = _PROFILE_COOLDOWNS.get(pid)
        if until is None:
            return 0
        rem = until - now_mono
        if rem <= 0:
            _PROFILE_COOLDOWNS.pop(pid, None)
            return 0
        return int(rem) + 1


def _set_profile_cooldown(profile_id: int, duration_sec: float = AI_PROFILE_COOLDOWN_SEC) -> None:
    pid = int(profile_id or 0)
    if pid <= 0:
        return
    bounded = max(1.0, min(AI_PROFILE_MAX_COOLDOWN_SEC, float(duration_sec)))
    with _COOLDOWN_LOCK:
        _PROFILE_COOLDOWNS[pid] = time.monotonic() + bounded


def resolve_provider_base_url(provider: str, raw_base_url: str | None) -> str:
    prov = (provider or "").strip().lower()
    cleaned = (raw_base_url or "").strip().rstrip("/")
    if cleaned and "://" not in cleaned:
        lower = cleaned.lower()
        scheme = "http://" if lower.startswith(("localhost", "127.", "10.", "192.168.", "172.")) else "https://"
        cleaned = f"{scheme}{cleaned}"
    if cleaned:
        return cleaned
    return PROVIDER_DEFAULT_BASE_URLS.get(prov, "")


def _openai_endpoint_candidates(base_url: str, suffix: str, *, is_official: bool) -> list[str]:
    """Build candidate URLs so root URLs like https://aiapi.ycyun.xyz/ automatically hit /v1/... on mlx-serve/vLLM."""
    clean_base = base_url.rstrip("/")
    if is_official:
        return [f"{clean_base}{suffix}"]
    parsed_path = (urlparse(clean_base).path or "").rstrip("/")
    if not parsed_path:
        return [f"{clean_base}/v1{suffix}", f"{clean_base}{suffix}"]
    return [f"{clean_base}{suffix}"]


def _strip_thinking_blocks(raw_text: str) -> str:
    """Remove <think>...</think> reasoning blocks emitted by Qwen3 / DeepSeek-R1 models."""
    if not raw_text:
        return ""
    cleaned = _THINK_BLOCK_RE.sub("", raw_text)
    cleaned = _UNCLOSED_THINK_RE.sub("", cleaned)
    return cleaned.strip()


def _scrub_error_text(raw_err: str, api_key: str = "") -> str:
    safe = redact_sensitive_urls(str(raw_err or ""))
    if api_key and len(api_key) >= 6:
        safe = safe.replace(api_key, "***")
    return safe[:350]


def _extract_http_error_detail(resp: Any, api_key: str = "") -> str:
    try:
        payload = resp.json()
        if isinstance(payload, dict):
            err_obj = payload.get("error")
            if isinstance(err_obj, dict) and err_obj.get("message"):
                return _scrub_error_text(str(err_obj["message"]), api_key)
            if isinstance(err_obj, str) and err_obj:
                return _scrub_error_text(err_obj, api_key)
            if payload.get("detail"):
                return _scrub_error_text(str(payload["detail"]), api_key)
    except Exception:
        pass
    return _scrub_error_text((getattr(resp, "text", "") or "")[:220], api_key)


def _record_profile_call_outcome(
    profile_id: int,
    *,
    status: str,
    error_message: str = "",
) -> None:
    if profile_id <= 0:
        return
    now_iso = utc_now_iso()
    try:
        with db.connection() as conn:
            if status == "ok":
                conn.execute(
                    """
                    UPDATE ai_profiles
                    SET last_status = 'ok', last_error = '', last_used_at = ?
                    WHERE id = ?
                    """,
                    (now_iso, profile_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE ai_profiles
                    SET last_status = ?, last_error = ?, last_used_at = ?
                    WHERE id = ?
                    """,
                    (status, error_message[:350], now_iso, profile_id),
                )
    except Exception as exc:
        logger.debug("Failed to update ai_profile status (%d): %s", profile_id, exc)


def _fallback_article_summary(title: str, raw_summary: str, cve_ids: list[str] | None = None) -> str:
    """Clean deterministic fallback summary when all AI providers are disabled or unreachable."""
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
    """Structured fallback summary for a CVE when all AI providers are disabled or unreachable."""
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


# ---------- Model Listing per Provider ----------
async def list_ollama_models(base_url: str | None = None, api_key: str = "") -> dict[str, Any]:
    """Query Ollama /api/tags to verify connectivity and return installed model names."""
    url = resolve_provider_base_url("ollama", base_url or db.get_setting("ollama_base_url", "http://localhost:11434"))
    headers: dict[str, str] = {"User-Agent": _AI_HTTP_USER_AGENT}
    if api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"
    try:
        target_url = validate_outbound_url(f"{url}/api/tags")
        resp = await safe_async_request(
            "GET",
            target_url,
            headers=headers,
            timeout=8.0,
            max_redirects=5,
            max_bytes=5 * 1024 * 1024,
        )
        if resp.status_code >= 400:
            detail = _extract_http_error_detail(resp, api_key)
            return {"ok": False, "url": url, "models": [], "error": f"HTTP {resp.status_code}: {detail}"}
        data = resp.json()
        models = [m.get("name") for m in data.get("models", []) if isinstance(m, dict) and m.get("name")]
        return {"ok": True, "url": url, "models": models, "error": ""}
    except (OutboundPolicyError, ValueError) as exc:
        return {"ok": False, "url": url, "models": [], "error": _scrub_error_text(str(exc), api_key)}
    except Exception as exc:
        return {"ok": False, "url": url, "models": [], "error": _scrub_error_text(str(exc), api_key)}


async def list_provider_models(
    provider: str,
    *,
    base_url: str | None = None,
    api_key: str = "",
) -> dict[str, Any]:
    """Verify connectivity and fetch available model IDs for OpenAI, Google Gemini, OpenAI Compatible, or Ollama."""
    prov = (provider or "").strip().lower()
    if prov not in VALID_AI_PROVIDERS:
        return {"ok": False, "url": "", "models": [], "error": f"지원하지 않는 AI 프로바이더입니다: {provider}"}

    resolved_url = resolve_provider_base_url(prov, base_url)
    clean_key = (api_key or "").strip()

    if prov == "ollama":
        return await list_ollama_models(base_url=resolved_url, api_key=clean_key)

    if not resolved_url:
        return {"ok": False, "url": "", "models": [], "error": "Base URL을 입력해 주세요."}

    if prov in {"openai", "google"} and not clean_key:
        return {"ok": False, "url": resolved_url, "models": [], "error": "API Key를 입력해 주세요."}

    try:
        if prov == "google":
            target_url = validate_outbound_url(f"{resolved_url}/models")
            resp = await safe_async_request(
                "GET",
                target_url,
                headers={"x-goog-api-key": clean_key, "User-Agent": _AI_HTTP_USER_AGENT},
                params={"pageSize": 100},
                timeout=10.0,
                max_redirects=5,
                max_bytes=5 * 1024 * 1024,
            )
            if resp.status_code >= 400:
                detail = _extract_http_error_detail(resp, clean_key)
                return {"ok": False, "url": resolved_url, "models": [], "error": f"HTTP {resp.status_code}: {detail}"}
            data = resp.json()
            models: list[str] = []
            for item in data.get("models") or []:
                if not isinstance(item, dict):
                    continue
                methods = item.get("supportedGenerationMethods") or []
                if methods and "generateContent" not in methods:
                    continue
                raw_name = str(item.get("name") or "").strip()
                if raw_name.startswith("models/"):
                    raw_name = raw_name[7:]
                if raw_name and raw_name not in models:
                    models.append(raw_name)
            models.sort(key=lambda m: (0 if m.startswith("gemini-2.5") else (1 if m.startswith("gemini-2") else 2), m))
            return {"ok": True, "url": resolved_url, "models": models, "error": ""}

        # openai & openai_compatible (auto-tries /v1/models when root URL like https://aiapi.ycyun.xyz/ is given)
        headers = {"User-Agent": _AI_HTTP_USER_AGENT}
        if clean_key:
            headers["Authorization"] = f"Bearer {clean_key}"
        candidates = _openai_endpoint_candidates(resolved_url, "/models", is_official=(prov == "openai"))
        resp = None
        for idx, cand_url in enumerate(candidates):
            target_url = validate_outbound_url(cand_url)
            resp = await safe_async_request(
                "GET",
                target_url,
                headers=headers,
                timeout=10.0,
                max_redirects=5,
                max_bytes=5 * 1024 * 1024,
            )
            if resp.status_code == 404 and idx + 1 < len(candidates):
                continue
            break
        assert resp is not None
        if resp.status_code >= 400:
            detail = _extract_http_error_detail(resp, clean_key)
            return {"ok": False, "url": resolved_url, "models": [], "error": f"HTTP {resp.status_code}: {detail}"}
        data = resp.json()
        raw_items = data.get("data") if isinstance(data, dict) else []
        models = []
        for item in raw_items or []:
            if not isinstance(item, dict):
                continue
            mid = str(item.get("id") or "").strip()
            if not mid:
                continue
            if prov == "openai" and mid.lower().startswith(_OPENAI_NON_CHAT_PREFIXES):
                continue
            if mid not in models:
                models.append(mid)
        if prov == "openai":
            models.sort(
                key=lambda m: (
                    0 if m.startswith(("gpt-4.1", "gpt-4o", "o4", "o3", "gpt-5")) else 1,
                    m,
                )
            )
        return {"ok": True, "url": resolved_url, "models": models[:120], "error": ""}
    except (OutboundPolicyError, ValueError) as exc:
        return {"ok": False, "url": resolved_url, "models": [], "error": _scrub_error_text(str(exc), clean_key)}
    except Exception as exc:
        return {"ok": False, "url": resolved_url, "models": [], "error": _scrub_error_text(str(exc), clean_key)}


# ---------- Provider Call Adapters ----------
def _raise_for_provider_http_error(resp: Any, provider_label: str, api_key: str = "") -> None:
    if resp.status_code < 400:
        return
    retry_after = parse_retry_after_header(resp.headers.get("Retry-After"))
    is_rl = resp.status_code == 429
    detail = _extract_http_error_detail(resp, api_key)
    raise AiProviderCallError(
        f"{provider_label} HTTP {resp.status_code}: {detail or '요청 실패'}",
        is_rate_limit=is_rl,
        retry_after_sec=retry_after,
    )


async def _call_openai_or_compatible(
    profile: dict[str, Any],
    system_prompt: str,
    user_prompt: str,
    *,
    timeout: float,
    is_official: bool,
) -> str:
    base_url = resolve_provider_base_url(profile["provider"], profile.get("base_url"))
    model = str(profile.get("model") or "").strip()
    api_key = str(profile.get("api_key") or "").strip()
    label = "OpenAI" if is_official else "OpenAI Compatible"

    if not base_url or not model:
        raise AiProviderCallError(f"{label} Base URL 또는 모델명이 설정되지 않았습니다.")
    if is_official and not api_key:
        raise AiProviderCallError("OpenAI API Key가 설정되지 않았습니다.")

    messages: list[dict[str, str]] = []
    if system_prompt.strip():
        messages.append({"role": "system", "content": system_prompt.strip()})
    messages.append({"role": "user", "content": user_prompt})

    payload: dict[str, Any] = {"model": model, "messages": messages}
    if is_official:
        if model.lower().startswith(_OPENAI_REASONING_PREFIXES):
            payload["max_completion_tokens"] = 700
        else:
            payload["temperature"] = 0.2
            payload["max_completion_tokens"] = 520
    else:
        payload["temperature"] = 0.2
        payload["max_tokens"] = 2048

    headers: dict[str, str] = {"User-Agent": _AI_HTTP_USER_AGENT}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    eff_timeout = timeout if is_official else max(timeout, 60.0)
    candidates = _openai_endpoint_candidates(base_url, "/chat/completions", is_official=is_official)
    resp = None
    try:
        for idx, cand_url in enumerate(candidates):
            target_url = validate_outbound_url(cand_url)
            resp = await safe_async_request(
                "POST",
                target_url,
                headers=headers,
                json_body=payload,
                timeout=eff_timeout,
                max_redirects=5,
                max_bytes=5 * 1024 * 1024,
            )
            if resp.status_code == 404 and idx + 1 < len(candidates):
                continue
            break
    except AiProviderCallError:
        raise
    except Exception as exc:
        raise AiProviderCallError(_scrub_error_text(f"{label} 연결 실패: {exc}", api_key)) from exc

    assert resp is not None

    _raise_for_provider_http_error(resp, label, api_key)
    data = resp.json()
    choices = data.get("choices") if isinstance(data, dict) else None
    if not choices or not isinstance(choices, list):
        raise AiProviderCallError(f"{label} 응답에 choices 항목이 없습니다.")
    msg = choices[0].get("message") if isinstance(choices[0], dict) else None
    content = msg.get("content") if isinstance(msg, dict) else ""
    if isinstance(content, list):
        text = "".join(
            str(part.get("text") or "")
            for part in content
            if isinstance(part, dict)
        ).strip()
    else:
        text = str(content or "").strip()
    text = _strip_thinking_blocks(text)
    if not text:
        raise AiProviderCallError(f"{label} 응답 본문이 비어 있습니다.")
    return text


async def _call_google_gemini(
    profile: dict[str, Any],
    system_prompt: str,
    user_prompt: str,
    *,
    timeout: float,
) -> str:
    base_url = resolve_provider_base_url("google", profile.get("base_url"))
    raw_model = str(profile.get("model") or "").strip()
    clean_model = raw_model[7:] if raw_model.startswith("models/") else raw_model
    api_key = str(profile.get("api_key") or "").strip()

    if not base_url or not clean_model:
        raise AiProviderCallError("Google Gemini 모델명이 설정되지 않았습니다.")
    if not _GEMINI_MODEL_ID_RE.fullmatch(clean_model):
        raise AiProviderCallError(f"유효하지 않은 Gemini 모델 식별자입니다: {clean_model}")
    if not api_key:
        raise AiProviderCallError("Google Gemini API Key가 설정되지 않았습니다.")

    payload: dict[str, Any] = {
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 650},
    }
    if system_prompt.strip():
        payload["systemInstruction"] = {"parts": [{"text": system_prompt.strip()}]}

    try:
        target_url = validate_outbound_url(f"{base_url}/models/{clean_model}:generateContent")
        resp = await safe_async_request(
            "POST",
            target_url,
            headers={"x-goog-api-key": api_key, "User-Agent": _AI_HTTP_USER_AGENT},
            json_body=payload,
            timeout=timeout,
            max_redirects=5,
            max_bytes=5 * 1024 * 1024,
        )
    except AiProviderCallError:
        raise
    except Exception as exc:
        raise AiProviderCallError(_scrub_error_text(f"Google Gemini 연결 실패: {exc}", api_key)) from exc

    _raise_for_provider_http_error(resp, "Google Gemini", api_key)
    data = resp.json()
    candidates = data.get("candidates") if isinstance(data, dict) else None
    if not candidates or not isinstance(candidates, list):
        raise AiProviderCallError("Google Gemini 응답에 생성 결과(candidates)가 없습니다.")
    content = candidates[0].get("content") if isinstance(candidates[0], dict) else None
    parts = content.get("parts") if isinstance(content, dict) else None
    text = "".join(
        str(p.get("text") or "") for p in (parts or []) if isinstance(p, dict)
    ).strip()
    if not text:
        raise AiProviderCallError("Google Gemini 응답 텍스트가 비어 있습니다.")
    return text


async def _call_ollama_profile(
    profile: dict[str, Any],
    system_prompt: str,
    user_prompt: str,
    *,
    timeout: float,
) -> str:
    base_url = resolve_provider_base_url("ollama", profile.get("base_url"))
    model = str(profile.get("model") or "").strip()
    api_key = str(profile.get("api_key") or "").strip()

    if not base_url or not model:
        raise AiProviderCallError("Ollama 서버 URL 또는 모델명이 설정되지 않았습니다.")

    full_prompt = f"{system_prompt.strip()}\n\n{user_prompt}" if system_prompt.strip() else user_prompt
    payload = {
        "model": model,
        "prompt": full_prompt,
        "stream": False,
        "options": {"temperature": 0.2, "num_predict": 2048},
    }
    headers: dict[str, str] = {"User-Agent": _AI_HTTP_USER_AGENT}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        target_url = validate_outbound_url(f"{base_url}/api/generate")
        resp = await safe_async_request(
            "POST",
            target_url,
            headers=headers,
            json_body=payload,
            timeout=max(timeout, 60.0),
            max_redirects=5,
            max_bytes=5 * 1024 * 1024,
        )
    except AiProviderCallError:
        raise
    except Exception as exc:
        raise AiProviderCallError(_scrub_error_text(f"Ollama 연결 실패: {exc}", api_key)) from exc

    _raise_for_provider_http_error(resp, "Ollama", api_key)
    data = resp.json()
    raw_resp = str((data.get("response") if isinstance(data, dict) else "") or "").strip()
    text = _strip_thinking_blocks(raw_resp)
    if not text:
        raise AiProviderCallError("Ollama 응답 본문이 비어 있습니다.")
    return text


async def call_single_ai_profile(
    profile: dict[str, Any],
    system_prompt: str,
    user_prompt: str,
    *,
    timeout: float = 30.0,
) -> str:
    prov = (profile.get("provider") or "").strip().lower()
    if prov == "openai":
        return await _call_openai_or_compatible(
            profile, system_prompt, user_prompt, timeout=timeout, is_official=True
        )
    if prov == "openai_compatible":
        return await _call_openai_or_compatible(
            profile, system_prompt, user_prompt, timeout=timeout, is_official=False
        )
    if prov == "google":
        return await _call_google_gemini(
            profile, system_prompt, user_prompt, timeout=timeout
        )
    if prov == "ollama":
        return await _call_ollama_profile(
            profile, system_prompt, user_prompt, timeout=timeout
        )
    raise AiProviderCallError(f"지원하지 않는 AI 프로바이더입니다: {prov}")


def get_enabled_ai_profiles() -> list[dict[str, Any]]:
    """Return enabled AI profiles in strict priority order (plus legacy Ollama fallback if table is empty)."""
    with db.connection() as conn:
        total_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM ai_profiles").fetchone()["cnt"]
        rows = conn.execute(
            "SELECT * FROM ai_profiles WHERE enabled = 1 ORDER BY priority ASC, id ASC"
        ).fetchall()

    profiles: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["api_key"] = decrypt_secret_safe(d.get("api_key_enc") or "")
        profiles.append(d)

    if not profiles and total_cnt == 0:
        legacy_on = db.get_setting("ollama_enabled", "false").lower() == "true"
        if legacy_on:
            profiles.append(
                {
                    "id": 0,
                    "name": "기본 Ollama",
                    "provider": "ollama",
                    "base_url": db.get_setting("ollama_base_url", "http://localhost:11434").rstrip("/"),
                    "api_key": "",
                    "model": db.get_setting("ollama_model", "llama3.2").strip(),
                    "enabled": 1,
                    "priority": 1,
                }
            )
    return profiles


async def generate_with_priority_failover(
    system_prompt: str,
    user_prompt: str,
    *,
    timeout: float = 30.0,
    force_ai: bool = False,
) -> tuple[str | None, dict[str, Any] | None]:
    """Execute prompt across enabled AI profiles in priority order with 60s cooldown circuit-breaker."""
    master_enabled = db.get_setting("ai_summary_enabled", "true").lower() == "true"
    legacy_ollama_on = db.get_setting("ollama_enabled", "false").lower() == "true"
    if not (master_enabled or legacy_ollama_on or force_ai):
        return None, None

    profiles = get_enabled_ai_profiles()
    if not profiles:
        return None, None

    ready_profiles: list[dict[str, Any]] = []
    cooled_profiles: list[tuple[int, dict[str, Any]]] = []
    for p in profiles:
        pid = int(p.get("id") or 0)
        rem = get_profile_cooldown_remaining(pid)
        if rem > 0:
            cooled_profiles.append((rem, p))
        else:
            ready_profiles.append(p)

    # Half-open recovery probe: if every enabled profile is currently cooling down,
    # probe the single profile whose cooldown expires soonest.
    attempt_chain = ready_profiles
    if not attempt_chain and cooled_profiles:
        cooled_profiles.sort(key=lambda pair: pair[0])
        attempt_chain = [cooled_profiles[0][1]]

    for prof in attempt_chain:
        pid = int(prof.get("id") or 0)
        p_name = prof.get("name") or prof.get("provider") or "AI"
        p_prov = prof.get("provider") or ""
        p_model = prof.get("model") or ""
        try:
            text = await call_single_ai_profile(prof, system_prompt, user_prompt, timeout=timeout)
            if pid > 0:
                reset_ai_profile_cooldowns(pid)
                _record_profile_call_outcome(pid, status="ok")
            return text, {"id": pid, "name": p_name, "provider": p_prov, "model": p_model}
        except AiProviderCallError as exc:
            err_msg = str(exc)
            status_code = "rate_limited" if exc.is_rate_limit else "error"
            cd_sec = (
                max(AI_PROFILE_COOLDOWN_SEC, exc.retry_after_sec)
                if (exc.is_rate_limit and exc.retry_after_sec)
                else AI_PROFILE_COOLDOWN_SEC
            )
            if pid > 0:
                _set_profile_cooldown(pid, cd_sec)
                _record_profile_call_outcome(pid, status=status_code, error_message=err_msg)
            logger.warning(
                "AI profile failed [%s / %s / %s] -> failing over (cooldown %.0fs): %s",
                p_name,
                p_prov,
                p_model,
                cd_sec,
                err_msg,
            )
        except Exception as exc:
            err_msg = _scrub_error_text(str(exc), str(prof.get("api_key") or ""))
            if pid > 0:
                _set_profile_cooldown(pid, AI_PROFILE_COOLDOWN_SEC)
                _record_profile_call_outcome(pid, status="error", error_message=err_msg)
            logger.warning(
                "AI profile unexpected error [%s / %s / %s] -> failing over: %s",
                p_name,
                p_prov,
                p_model,
                err_msg,
            )

    return None, None


async def test_single_ai_profile(profile_id: int) -> dict[str, Any]:
    """Run a live sample 3-line summary against one specific profile (bypassing cooldown)."""
    with db.connection() as conn:
        row = conn.execute("SELECT * FROM ai_profiles WHERE id = ?", (profile_id,)).fetchone()
    if row is None:
        raise KeyError("AI 프로필을 찾을 수 없습니다.")

    prof = dict(row)
    prof["api_key"] = decrypt_secret_safe(prof.get("api_key_enc") or "")
    system_prompt = db.get_setting("ollama_prompt", DEFAULT_OLLAMA_PROMPT)
    user_prompt = (
        "[제목]\nOpenSSL 3.0.x 원격 버퍼 오버리드 보안 업데이트 권고\n"
        "관련 CVE: CVE-2024-5535\n\n"
        "[내용]\nOpenSSL 3.0.0~3.0.13 버전의 SSL_select_next_proto 함수에서 버퍼 오버리드 취약점이 발견되어 "
        "3.0.14 이상 버전으로 보안 업데이트 적용을 권고합니다.\n\n[3줄 요약]"
    )

    started = time.perf_counter()
    try:
        summary = await call_single_ai_profile(prof, system_prompt, user_prompt, timeout=25.0)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        reset_ai_profile_cooldowns(profile_id)
        _record_profile_call_outcome(profile_id, status="ok")
        return {
            "ok": True,
            "profile_id": profile_id,
            "profile_name": prof["name"],
            "provider": prof["provider"],
            "model": prof["model"],
            "latency_ms": elapsed_ms,
            "summary": summary,
            "summary_preview": summary,
            "error": "",
        }
    except AiProviderCallError as exc:
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        err_msg = str(exc)
        _record_profile_call_outcome(
            profile_id,
            status="rate_limited" if exc.is_rate_limit else "error",
            error_message=err_msg,
        )
        return {
            "ok": False,
            "profile_id": profile_id,
            "profile_name": prof["name"],
            "provider": prof["provider"],
            "model": prof["model"],
            "latency_ms": elapsed_ms,
            "summary": "",
            "summary_preview": "",
            "error": err_msg,
        }
    except Exception as exc:
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        err_msg = _scrub_error_text(str(exc), prof["api_key"])
        _record_profile_call_outcome(profile_id, status="error", error_message=err_msg)
        return {
            "ok": False,
            "profile_id": profile_id,
            "profile_name": prof["name"],
            "provider": prof["provider"],
            "model": prof["model"],
            "latency_ms": elapsed_ms,
            "summary": "",
            "summary_preview": "",
            "error": err_msg,
        }


async def summarize_article(
    title: str,
    raw_summary: str,
    cve_ids: list[str] | None = None,
    force_ai: bool = False,
) -> tuple[str, bool]:
    """Generate a 3-line Korean summary for a security advisory across the configured AI profile priority pool."""
    system_prompt = db.get_setting("ollama_prompt", DEFAULT_OLLAMA_PROMPT)
    cve_line = f"\n관련 CVE: {', '.join(cve_ids)}" if cve_ids else ""
    user_prompt = f"[제목]\n{title}{cve_line}\n\n[내용]\n{raw_summary or '(본문 없음)'}\n\n[3줄 요약]"
    ai_text, _used_profile = await generate_with_priority_failover(
        system_prompt,
        user_prompt,
        timeout=30.0,
        force_ai=force_ai,
    )
    if ai_text:
        return ai_text, True

    return _fallback_article_summary(title, raw_summary, cve_ids), False


async def summarize_cve(
    cve_data: dict[str, Any],
    related_articles: list[dict[str, Any]],
    force_ai: bool = False,
) -> tuple[str, bool]:
    """Generate a Korean summary for a specific CVE combining NVD data + Korean advisories."""
    products_desc = ", ".join(
        f"{p.get('vendor', '')}/{p.get('product', '')} {p.get('range_label', '')}".strip()
        for p in (cve_data.get("affected_products") or [])[:8]
    )
    kor_notes = "\n".join(
        f"- {a.get('title', '')}: {(a.get('raw_summary') or '')[:180]}" for a in related_articles[:3]
    )
    system_prompt = (
        "당신은 한국어 사이버 보안 취약점 분석가입니다. 아래 CVE 공식 정보와 국내 공지를 바탕으로 "
        "실무자가 바로 이해할 수 있도록 한국어로 정확히 4줄 불릿(-)으로 요약하세요.\n"
        "- 1줄: 영향 제품 및 취약 버전 범위\n"
        "- 2줄: 취약점 핵심 원인 및 공격 시나리오\n"
        "- 3줄: 위험도(CVSS) 및 보안 영향\n"
        "- 4줄: 권장 패치 및 대응 조치\n"
        "불필요한 서론 없이 4줄만 간결하게 작성하세요."
    )
    user_prompt = (
        f"CVE ID: {cve_data.get('cve_id')}\n"
        f"CVSS: {cve_data.get('cvss_score')} ({cve_data.get('cvss_severity')}) {cve_data.get('cvss_vector')}\n"
        f"CWE: {cve_data.get('cwe_ids')}\n"
        f"영향 제품: {products_desc or '미상'}\n"
        f"공식 설명: {cve_data.get('description')}\n"
        f"국내 관련 공지:\n{kor_notes or '없음'}\n\n"
        "[한국어 4줄 요약]"
    )
    ai_text, _used_profile = await generate_with_priority_failover(
        system_prompt,
        user_prompt,
        timeout=30.0,
        force_ai=force_ai,
    )
    if ai_text:
        return ai_text, True

    return _fallback_cve_summary(cve_data, related_articles), False


def parse_ai_affected_products_json(raw_text: str) -> list[dict[str, Any]]:
    """Parse a JSON array of affected products returned by an AI provider."""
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
    """Use configured AI priority pool to extract structured affected products when official tables are absent."""
    extract_allowed = db.get_setting("ai_extract_cve_products", "true").lower() == "true"
    if not extract_allowed:
        return []

    kor_notes = "\n".join(
        f"- {a.get('title', '')}: {(a.get('raw_summary') or '')[:220]}" for a in (related_articles or [])[:3]
    )
    system_prompt = (
        "You are a vulnerability metadata extractor. From the CVE description and advisory below, "
        "extract ONLY the actually VULNERABLE products and affected version ranges (ignore products explicitly marked 'not affected' or 'unaffected').\n"
        "Return ONLY a valid JSON array with objects having keys:\n"
        '[{"product": "lowercase package/product name", "product_display": "Display Name", '
        '"versionStartIncluding": "x.y.z or null", "versionEndExcluding": "x.y.z or null", '
        '"versionEndIncluding": "x.y.z or null", "fixed_version": "patched version or empty string"}]\n'
        "Do not output any explanation or markdown text outside the JSON array."
    )
    user_prompt = (
        f"CVE: {cve_id}\n"
        f"Description: {(description or '')[:1400]}\n"
        f"Korean advisories:\n{kor_notes or 'None'}\n\nJSON:"
    )
    raw, _used_profile = await generate_with_priority_failover(
        system_prompt,
        user_prompt,
        timeout=25.0,
        force_ai=False,
    )
    if not raw:
        return []
    return parse_ai_affected_products_json(raw)
