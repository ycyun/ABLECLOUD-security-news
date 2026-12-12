from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.database import Database
from app.services import summarizer as sum_mod


def _make_httpx_response(
    status_code: int,
    json_data: Any = None,
    *,
    text_data: str = "",
    headers: dict[str, str] | None = None,
    url: str = "https://example.com",
) -> httpx.Response:
    req = httpx.Request("POST", url)
    if json_data is not None:
        return httpx.Response(status_code, json=json_data, headers=headers, request=req)
    return httpx.Response(status_code, text=text_data, headers=headers, request=req)


def test_admin_policy_subtab_order_branding_behind_ai(client):
    res = client.get("/")
    assert res.status_code == 200
    html = res.text

    # Sidebar menu label reflects new order: 수집 · AI · 일반
    assert "<span>수집 · AI · 일반</span>" in html

    # Subtab buttons order inside admin-policy: feeds (active) -> collection -> cve -> ai -> branding
    bar_match = re.search(
        r'<div class="subtab-bar" data-subtab-group="admin-policy"[^>]*>([\s\S]*?)</div>',
        html,
    )
    assert bar_match is not None
    bar_html = bar_match.group(1)
    btn_order = re.findall(r'data-subtab="([^"]+)"', bar_html)
    assert btn_order == ["feeds", "collection", "cve", "ai", "branding"]
    assert btn_order.index("branding") > btn_order.index("ai")

    # Feeds is the default active subtab button & panel
    assert re.search(r'class="subtab-btn active"[^>]*data-subtab="feeds"', bar_html) is not None
    panel_order = re.findall(
        r'class="subtab-panel[^"]*"\s+data-subpanel-group="admin-policy"\s+data-subpanel="([^"]+)"',
        html,
    )
    assert panel_order == ["feeds", "collection", "cve", "ai", "branding"]


def test_ai_profiles_crud_encryption_reorder_and_ssrf(client, isolated_db):
    # 1. OpenAI and Google require an API key; OpenAI Compatible requires base_url
    assert (
        client.post(
            "/api/ai-profiles",
            json={"name": "NoKeyOpenAI", "provider": "openai", "model": "gpt-4o-mini"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/ai-profiles",
            json={"name": "NoUrlCompat", "provider": "openai_compatible", "model": "qwen2.5"},
        ).status_code
        == 400
    )

    # 2. Create multiple profiles (including two OpenAI keys and one Gemini key)
    p1 = client.post(
        "/api/ai-profiles",
        json={
            "name": "OpenAI 메인 #1",
            "provider": "openai",
            "api_key": "sk-openai-secret-key-111111",
            "model": "gpt-4o-mini",
            "enabled": True,
        },
    )
    assert p1.status_code == 201
    p1_data = p1.json()
    assert p1_data["priority"] == 1
    assert p1_data["api_key_set"] is True
    assert "111111" not in p1_data["api_key"] or "*" in p1_data["api_key"]
    assert p1_data["api_key"] != "sk-openai-secret-key-111111"
    assert p1_data["effective_base_url"] == "https://api.openai.com/v1"

    p2 = client.post(
        "/api/ai-profiles",
        json={
            "name": "Google Gemini 백업",
            "provider": "google",
            "api_key": "AIzaSySecretGeminiKey222222",
            "model": "gemini-2.5-flash",
            "enabled": True,
        },
    )
    assert p2.status_code == 201
    p2_data = p2.json()
    assert p2_data["priority"] == 2
    assert p2_data["effective_base_url"] == "https://generativelanguage.googleapis.com/v1beta"

    p3 = client.post(
        "/api/ai-profiles",
        json={
            "name": "OpenAI 예비 #2",
            "provider": "openai",
            "api_key": "sk-openai-secret-key-333333",
            "model": "gpt-4.1-mini",
            "enabled": True,
        },
    )
    assert p3.status_code == 201
    p3_data = p3.json()
    assert p3_data["priority"] == 3

    # Verify DB stores encrypted secrets (enc:v1:), never plaintext
    with isolated_db.connection() as conn:
        rows = conn.execute("SELECT api_key_enc FROM ai_profiles ORDER BY priority ASC").fetchall()
    assert len(rows) == 3
    for r in rows:
        assert r["api_key_enc"].startswith("enc:v1:")
        assert "sk-openai" not in r["api_key_enc"]
        assert "AIzaSy" not in r["api_key_enc"]

    # 3. Updating name/model without resending api_key (or sending masked placeholder) preserves key
    upd = client.put(
        f"/api/ai-profiles/{p1_data['id']}",
        json={"name": "OpenAI 1순위 키", "api_key": p1_data["api_key"], "model": "gpt-4.1-nano"},
    )
    assert upd.status_code == 200
    assert upd.json()["name"] == "OpenAI 1순위 키"
    assert upd.json()["model"] == "gpt-4.1-nano"
    assert upd.json()["api_key_set"] is True

    # 4. Reorder priority: Gemini (p2) -> OpenAI #2 (p3) -> OpenAI #1 (p1)
    reordered = client.post(
        "/api/ai-profiles/reorder",
        json={"ordered_ids": [p2_data["id"], p3_data["id"], p1_data["id"]]},
    )
    assert reordered.status_code == 200
    r_list = reordered.json()
    assert [x["id"] for x in r_list] == [p2_data["id"], p3_data["id"], p1_data["id"]]
    assert [x["priority"] for x in r_list] == [1, 2, 3]

    # 5. SSRF protection on private IP base_url when enabled
    ssrf_blocked = client.post(
        "/api/ai-profiles",
        json={
            "name": "사내 vLLM",
            "provider": "openai_compatible",
            "base_url": "http://10.20.30.40:8000/v1",
            "api_key": "internal-token-1234",
            "model": "Qwen/Qwen2.5-7B-Instruct",
            "enabled": True,
        },
    )
    assert ssrf_blocked.status_code == 400

    # Allowlist 10.20.30.40/32 -> creation succeeds
    allow_resp = client.put("/api/settings", json={"outbound_allowed_cidrs": "10.20.30.40/32"})
    assert allow_resp.status_code == 200

    vllm_ok = client.post(
        "/api/ai-profiles",
        json={
            "name": "사내 vLLM",
            "provider": "openai_compatible",
            "base_url": "http://10.20.30.40:8000/v1",
            "api_key": "internal-token-1234",
            "model": "Qwen/Qwen2.5-7B-Instruct",
            "enabled": True,
        },
    )
    assert vllm_ok.status_code == 201
    vllm_id = vllm_ok.json()["id"]

    # Clearing outbound_allowed_cidrs while local vLLM profile is enabled is rejected by PUT /api/settings
    clear_allow_fail = client.put("/api/settings", json={"outbound_allowed_cidrs": ""})
    assert clear_allow_fail.status_code == 400

    # Optional key can be cleared on openai_compatible
    cleared_key = client.put(
        f"/api/ai-profiles/{vllm_id}",
        json={"clear_api_key": True, "enabled": False},
    )
    assert cleared_key.status_code == 200
    assert cleared_key.json()["api_key_set"] is False

    # Now that local vLLM is disabled, clearing outbound_allowed_cidrs succeeds
    assert client.put("/api/settings", json={"outbound_allowed_cidrs": ""}).status_code == 200

    # Delete profile renormalizes priorities
    assert client.delete(f"/api/ai-profiles/{p3_data['id']}").status_code == 200
    remaining = client.get("/api/ai-profiles").json()
    assert [x["priority"] for x in remaining] == [1, 2, 3]


@pytest.mark.asyncio
async def test_all_four_ai_provider_adapters_and_models_probe(client, monkeypatch):
    captured_calls: list[dict[str, Any]] = []

    async def fake_safe_request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        captured_calls.append({"method": method, "url": url, **kwargs})
        headers = kwargs.get("headers") or {}

        # 1. OpenAI endpoints
        if "api.openai.com" in url:
            assert headers.get("Authorization") == "Bearer sk-test-openai-9999"
            if url.endswith("/models"):
                return _make_httpx_response(
                    200,
                    {
                        "data": [
                            {"id": "gpt-4o-mini"},
                            {"id": "whisper-1"},
                            {"id": "text-embedding-3-small"},
                            {"id": "gpt-4.1-mini"},
                        ]
                    },
                    url=url,
                )
            if url.endswith("/chat/completions"):
                body = kwargs.get("json_body") or {}
                assert "max_completion_tokens" in body
                return _make_httpx_response(
                    200,
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": "- 영향: OpenSSL 3.0\n- 원인: 버퍼 오버리드\n- 조치: 3.0.14 패치"
                                }
                            }
                        ]
                    },
                    url=url,
                )

        # 2. Google Gemini endpoints (API key MUST be in x-goog-api-key header, NEVER in URL)
        if "generativelanguage.googleapis.com" in url:
            assert "AIza" not in url
            assert "key=" not in url
            assert headers.get("x-goog-api-key") == "AIzaTestGeminiKey8888"
            if url.endswith("/models"):
                return _make_httpx_response(
                    200,
                    {
                        "models": [
                            {
                                "name": "models/gemini-2.5-flash",
                                "supportedGenerationMethods": ["generateContent", "countTokens"],
                            },
                            {
                                "name": "models/text-embedding-004",
                                "supportedGenerationMethods": ["embedContent"],
                            },
                        ]
                    },
                    url=url,
                )
            if ":generateContent" in url:
                body = kwargs.get("json_body") or {}
                assert "contents" in body
                return _make_httpx_response(
                    200,
                    {
                        "candidates": [
                            {
                                "content": {
                                    "parts": [
                                        {"thought": True, "text": "internal thinking..."},
                                        {
                                            "text": "- 영향: Gemini 테스트 제품\n- 원인: 원격 코드 실행\n- 조치: 즉시 업데이트"
                                        },
                                    ]
                                }
                            }
                        ]
                    },
                    url=url,
                )

        # 3. OpenAI Compatible endpoint (e.g., OpenRouter / vLLM)
        if "openrouter.example.com" in url:
            if url.endswith("/chat/completions"):
                body = kwargs.get("json_body") or {}
                assert "max_tokens" in body
                return _make_httpx_response(
                    200,
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": "- 영향: vLLM 호환 제품\n- 원인: 권한 상승\n- 조치: 보안 패치 적용"
                                }
                            }
                        ]
                    },
                    url=url,
                )

        # 4. Ollama endpoint
        if "ollama.example.com" in url:
            if url.endswith("/api/tags"):
                return _make_httpx_response(
                    200,
                    {"models": [{"name": "llama3.2:latest"}, {"name": "qwen2.5:7b"}]},
                    url=url,
                )
            if url.endswith("/api/generate"):
                return _make_httpx_response(
                    200,
                    {"response": "- 영향: Ollama 제품\n- 원인: 입력 검증 미흡\n- 조치: 최신 버전 적용"},
                    url=url,
                )

        return _make_httpx_response(404, {"error": "not mocked"}, url=url)

    monkeypatch.setattr(sum_mod, "safe_async_request", fake_safe_request)

    # Probe models for OpenAI (filters out whisper & embedding)
    m_openai = client.post(
        "/api/ai-profiles/models",
        json={"provider": "openai", "api_key": "sk-test-openai-9999"},
    ).json()
    assert m_openai["ok"] is True
    assert m_openai["models"] == ["gpt-4.1-mini", "gpt-4o-mini"]

    # Probe models for Google Gemini (filters out embedContent-only models & strips 'models/')
    m_google = client.post(
        "/api/ai-profiles/models",
        json={"provider": "google", "api_key": "AIzaTestGeminiKey8888"},
    ).json()
    assert m_google["ok"] is True
    assert m_google["models"] == ["gemini-2.5-flash"]

    # Probe models for Ollama
    m_ollama = client.post(
        "/api/ai-profiles/models",
        json={"provider": "ollama", "base_url": "https://ollama.example.com"},
    ).json()
    assert m_ollama["ok"] is True
    assert m_ollama["models"] == ["llama3.2:latest", "qwen2.5:7b"]

    # Create & live-test each of the 4 provider profiles via POST /api/ai-profiles/{id}/test
    profiles_to_test = [
        {
            "name": "OpenAI 공식",
            "provider": "openai",
            "api_key": "sk-test-openai-9999",
            "model": "gpt-4o-mini",
            "expected_snippet": "OpenSSL 3.0",
        },
        {
            "name": "Gemini 공식",
            "provider": "google",
            "api_key": "AIzaTestGeminiKey8888",
            "model": "gemini-2.5-flash",
            "expected_snippet": "Gemini 테스트 제품",
        },
        {
            "name": "OpenRouter 호환",
            "provider": "openai_compatible",
            "base_url": "https://openrouter.example.com/v1",
            "api_key": "",
            "model": "deepseek-chat",
            "expected_snippet": "vLLM 호환 제품",
        },
        {
            "name": "사내 Ollama",
            "provider": "ollama",
            "base_url": "https://ollama.example.com",
            "api_key": "",
            "model": "llama3.2",
            "expected_snippet": "Ollama 제품",
        },
    ]

    for spec in profiles_to_test:
        expected_snippet = spec.pop("expected_snippet")
        created = client.post("/api/ai-profiles", json=spec)
        assert created.status_code == 201
        pid = created.json()["id"]

        tested = client.post(f"/api/ai-profiles/{pid}/test")
        assert tested.status_code == 200
        t_json = tested.json()
        assert t_json["ok"] is True
        assert expected_snippet in t_json["summary_preview"]

    # Confirm all 4 profiles now report last_status == "ok"
    all_profs = client.get("/api/ai-profiles").json()
    assert len(all_profs) == 4
    assert all(p["last_status"] == "ok" for p in all_profs)
    assert len(captured_calls) >= 7


@pytest.mark.asyncio
async def test_priority_failover_circuit_breaker_cooldown_and_fallback(client, monkeypatch):
    # Priority 1: OpenAI Key #1 -> Priority 2: Gemini -> Priority 3: OpenAI Key #2
    p1 = client.post(
        "/api/ai-profiles",
        json={
            "name": "1순위 OpenAI #1",
            "provider": "openai",
            "api_key": "sk-key-one-111111",
            "model": "gpt-4o-mini",
        },
    ).json()
    p2 = client.post(
        "/api/ai-profiles",
        json={
            "name": "2순위 Gemini",
            "provider": "google",
            "api_key": "AIzaGeminiKey222222",
            "model": "gemini-2.5-flash",
        },
    ).json()
    p3 = client.post(
        "/api/ai-profiles",
        json={
            "name": "3순위 OpenAI #2",
            "provider": "openai",
            "api_key": "sk-key-two-333333",
            "model": "gpt-4.1-mini",
        },
    ).json()

    call_log: list[str] = []
    fail_all = False

    async def fake_failover_request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        headers = kwargs.get("headers") or {}
        if "api.openai.com" in url and headers.get("Authorization") == "Bearer sk-key-one-111111":
            call_log.append("openai-1")
            return _make_httpx_response(
                429,
                {"error": {"message": "Rate limit exceeded for sk-key-one-111111"}},
                headers={"Retry-After": "45"},
                url=url,
            )
        if "generativelanguage.googleapis.com" in url:
            call_log.append("gemini-2")
            if fail_all:
                return _make_httpx_response(503, {"error": {"message": "Service unavailable"}}, url=url)
            return _make_httpx_response(
                200,
                {
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {
                                        "text": "- 영향: Apache Tomcat 10.1\n- 원인: 원격 코드 실행\n- 조치: 10.1.30 업데이트"
                                    }
                                ]
                            }
                        }
                    ]
                },
                url=url,
            )
        if "api.openai.com" in url and headers.get("Authorization") == "Bearer sk-key-two-333333":
            call_log.append("openai-3")
            if fail_all:
                return _make_httpx_response(500, {"error": {"message": "Upstream error"}}, url=url)
            return _make_httpx_response(
                200,
                {"choices": [{"message": {"content": "- 백업 OpenAI #2 요약"}}]},
                url=url,
            )
        return _make_httpx_response(500, {"error": "unexpected"}, url=url)

    monkeypatch.setattr(sum_mod, "safe_async_request", fake_failover_request)

    # First call: OpenAI #1 returns 429 -> enters cooldown -> immediately fails over to Gemini #2!
    text1, used_ai1 = await sum_mod.summarize_article(
        "Apache Tomcat 보안 권고",
        "Apache Tomcat 10.1 버전에서 RCE 취약점이 발견되었습니다.",
    )
    assert used_ai1 is True
    assert "Apache Tomcat 10.1" in text1
    assert call_log == ["openai-1", "gemini-2"]

    # Check profile status API: p1 is in cooldown & API key was scrubbed from last_error!
    profs = {p["id"]: p for p in client.get("/api/ai-profiles").json()}
    assert profs[p1["id"]]["last_status"] == "rate_limited"
    assert profs[p1["id"]]["in_cooldown"] is True
    assert profs[p1["id"]]["cooldown_remaining_sec"] > 0
    assert "sk-key-one-111111" not in profs[p1["id"]]["last_error"]
    assert profs[p2["id"]]["last_status"] == "ok"

    # Second call immediately after: OpenAI #1 is skipped due to 60s circuit-breaker cooldown; Gemini #2 handles directly!
    call_log.clear()
    text2, used_ai2 = await sum_mod.summarize_cve(
        {
            "cve_id": "CVE-2026-9999",
            "description": "Remote code execution in Apache Tomcat.",
            "cvss_score": 9.8,
            "cvss_severity": "CRITICAL",
        },
        [],
    )
    assert used_ai2 is True
    assert call_log == ["gemini-2"]

    # Third call when ALL remaining providers fail: falls back cleanly to deterministic structured text summary
    fail_all = True
    call_log.clear()
    sum_mod.reset_ai_profile_cooldowns()
    text3, used_ai3 = await sum_mod.summarize_article(
        "긴급 커널 보안 업데이트",
        "Linux Kernel 권한 상승 취약점에 대한 패치를 적용하세요.",
    )
    assert used_ai3 is False
    assert "긴급 커널 보안 업데이트" in text3
    assert call_log == ["openai-1", "gemini-2", "openai-3"]

    # Global kill-switch ai_summary_enabled=False skips all outbound AI calls
    call_log.clear()
    sum_mod.reset_ai_profile_cooldowns()
    assert client.put("/api/settings", json={"ai_summary_enabled": False}).status_code == 200
    text4, used_ai4 = await sum_mod.summarize_article("테스트 공지", "원문 요약입니다.")
    assert used_ai4 is False
    assert call_log == []


@pytest.mark.asyncio
async def test_cve_product_extraction_toggle_and_legacy_ollama_migration(client, tmp_path: Path, monkeypatch):
    client.post(
        "/api/ai-profiles",
        json={
            "name": "OpenAI 추출기",
            "provider": "openai",
            "api_key": "sk-extract-key-7777",
            "model": "gpt-4o-mini",
        },
    )

    ai_calls = 0

    async def fake_extract_request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        nonlocal ai_calls
        ai_calls += 1
        return _make_httpx_response(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": '[{"product":"nginx","versionEndExcluding":"1.26.2","fixed_version":"1.26.2"}]'
                        }
                    }
                ]
            },
            url=url,
        )

    monkeypatch.setattr(sum_mod, "safe_async_request", fake_extract_request)

    # 1. With ai_extract_cve_products=True (default), extracts structured affected products via priority AI chain
    items_on = await sum_mod.extract_affected_products_with_ai(
        "CVE-2026-1111",
        "nginx before 1.26.2 allows HTTP request smuggling.",
    )
    assert ai_calls == 1
    assert len(items_on) == 1
    assert items_on[0]["product"] == "nginx"
    assert items_on[0]["versionEndExcluding"] == "1.26.2"

    # 2. Turning off ai_extract_cve_products saves tokens by skipping AI calls completely
    upd = client.put("/api/settings", json={"ai_extract_cve_products": False})
    assert upd.status_code == 200
    assert upd.json()["ai_extract_cve_products"] is False

    items_off = await sum_mod.extract_affected_products_with_ai(
        "CVE-2026-1111",
        "nginx before 1.26.2 allows HTTP request smuggling.",
    )
    assert items_off == []
    assert ai_calls == 1  # Unchanged!

    # 3. Legacy DB auto-migration: when ollama_enabled='true' and ai_profiles is empty, init_db seeds '기본 Ollama'
    legacy_db_path = tmp_path / "legacy_ollama.db"
    raw_conn = sqlite3.connect(str(legacy_db_path))
    try:
        raw_conn.execute("CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        raw_conn.executemany(
            "INSERT INTO app_settings (key, value) VALUES (?, ?)",
            [
                ("ollama_enabled", "true"),
                ("ollama_base_url", "http://127.0.0.1:11434"),
                ("ollama_model", "qwen2.5:7b"),
            ],
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    migrated_db = Database(legacy_db_path)
    migrated_db.init_db()
    with migrated_db.connection() as conn:
        seeded = conn.execute("SELECT * FROM ai_profiles ORDER BY priority ASC").fetchall()
    assert len(seeded) == 1
    assert seeded[0]["name"] == "기본 Ollama"
    assert seeded[0]["provider"] == "ollama"
    assert seeded[0]["base_url"] == "http://127.0.0.1:11434"
    assert seeded[0]["model"] == "qwen2.5:7b"
    assert seeded[0]["enabled"] == 1
    assert seeded[0]["priority"] == 1


@pytest.mark.asyncio
async def test_mlx_serve_root_url_auto_v1_and_thinking_strip(client, monkeypatch):
    hit_urls: list[str] = []

    async def fake_mlx_request(method: str, url: str, **kwargs: Any) -> httpx.Response:
        hit_urls.append(url)
        if url == "https://aiapi.ycyun.xyz/v1/models":
            return _make_httpx_response(
                200,
                {"data": [{"id": "ddalcu/Qwen3.6-35B-A3B-MLX-Serve-4bit:latest"}]},
                url=url,
            )
        if url == "https://aiapi.ycyun.xyz/v1/chat/completions":
            return _make_httpx_response(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    "<think>\n사용자가 3줄 요약을 요청했으므로 핵심만 정리한다.\n</think>\n"
                                    "- 영향: OpenSSL 3.0.0~3.0.13\n"
                                    "- 원인: SSL_select_next_proto 버퍼 오버리드\n"
                                    "- 조치: 3.0.14 이상 보안 패치 적용"
                                )
                            }
                        }
                    ]
                },
                url=url,
            )
        return _make_httpx_response(404, {"error": "not found"}, url=url)

    monkeypatch.setattr(sum_mod, "safe_async_request", fake_mlx_request)

    # 1. Entering bare root URL https://aiapi.ycyun.xyz/ in openai_compatible auto-discovers /v1/models
    probe = client.post(
        "/api/ai-profiles/models",
        json={"provider": "openai_compatible", "base_url": "https://aiapi.ycyun.xyz/"},
    )
    assert probe.status_code == 200
    assert probe.json()["ok"] is True
    assert probe.json()["models"] == ["ddalcu/Qwen3.6-35B-A3B-MLX-Serve-4bit:latest"]

    # 2. Registering with bare root URL https://aiapi.ycyun.xyz/ and testing strips <think>...</think>
    created = client.post(
        "/api/ai-profiles",
        json={
            "name": "로컬 mlx-serve",
            "provider": "openai_compatible",
            "base_url": "https://aiapi.ycyun.xyz/",
            "api_key": "",
            "model": "ddalcu/Qwen3.6-35B-A3B-MLX-Serve-4bit:latest",
            "enabled": True,
        },
    )
    assert created.status_code == 201
    pid = created.json()["id"]

    tested = client.post(f"/api/ai-profiles/{pid}/test").json()
    assert tested["ok"] is True
    assert "<think>" not in tested["summary_preview"]
    assert "OpenSSL 3.0.0~3.0.13" in tested["summary_preview"]
    assert "https://aiapi.ycyun.xyz/v1/models" in hit_urls
    assert "https://aiapi.ycyun.xyz/v1/chat/completions" in hit_urls

