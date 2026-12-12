from __future__ import annotations

import json

import pytest

from app.services.command_handler import handle_bot_command
from app.services.notifiers.discord_bot import build_discord_article_payload, build_discord_cve_payload
from app.services.notifiers.synology import build_synology_article_text, build_synology_cve_text
from app.services.notifiers.telegram import build_telegram_article_html, build_telegram_cve_html

SAMPLE_ARTICLE = {
    "id": 1,
    "feed_name": "보호나라 보안공지",
    "source_group": "보호나라",
    "title": "<script>alert(1)</script> OpenSSL 긴급 패치",
    "link": "https://knvd.krcert.or.kr/detail?id=1",
    "raw_summary": "원격 코드 실행 취약점",
    "ai_summary": "- 영향: OpenSSL 3.0.x\n- 원인: 버퍼 오버리드\n- 조치: 3.0.14 패치",
    "published_at": "2026-12-04T09:00:00+09:00",
    "is_urgent": True,
    "cve_ids": "CVE-2024-5535",
    "affected_assets": [
        {"tag": "v4.0.1-ccvm", "matches": [{"product": "openssl", "version": "3.0.7"}]}
    ],
}


def test_notifier_payload_formatting_and_escaping():
    tg_html = build_telegram_article_html(SAMPLE_ARTICLE)
    assert "&lt;script&gt;" in tg_html
    assert "v4.0.1-ccvm" in tg_html
    assert "CVE-2024-5535" in tg_html

    dc_payload = build_discord_article_payload(SAMPLE_ARTICLE)
    embed = dc_payload["embeds"][0]
    assert embed["color"] == 0xDC2626  # Red when asset impacted
    assert any("v4.0.1-ccvm" in f["value"] for f in embed["fields"])

    syno_text = build_synology_article_text(SAMPLE_ARTICLE)
    assert "<https://knvd.krcert.or.kr/detail?id=1|원문 공지 보기>" in syno_text
    assert "v4.0.1-ccvm" in syno_text


def test_cve_report_highlights_korean_advisories():
    cve_data = {
        "cve_id": "CVE-2024-5535",
        "cvss_score": 9.1,
        "cvss_severity": "CRITICAL",
        "source": "NVD API 2.0",
        "cwe_ids": "CWE-125",
        "ai_summary": "- OpenSSL 취약점 요약",
        "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-5535",
        "affected_assets": [{"tag": "gpu1", "matches": [{"product": "openssl", "version": "3.0.7"}]}],
        "related_articles": [
            {
                "source_group": "보호나라",
                "title": "OpenSSL 보안 업데이트 권고",
                "link": "https://knvd.krcert.or.kr/detailSecu.do?id=777",
                "published_at": "2026-12-04T09:00:00+09:00",
            }
        ],
    }

    tg = build_telegram_cve_html(cve_data)
    assert "국내 보호나라·KISA" in tg
    assert tg.index("knvd.krcert.or.kr") < tg.index("nvd.nist.gov")

    syno = build_synology_cve_text(cve_data)
    assert "<https://knvd.krcert.or.kr/detailSecu.do?id=777|OpenSSL 보안 업데이트 권고>" in syno
    assert syno.index("knvd.krcert.or.kr") < syno.index("nvd.nist.gov")

    dc = build_discord_cve_payload(cve_data)["embeds"][0]
    assert dc["url"] == "https://knvd.krcert.or.kr/detailSecu.do?id=777"
    assert any("국내 보호나라" in f["name"] and "knvd.krcert.or.kr" in f["value"] for f in dc["fields"])


@pytest.mark.asyncio
async def test_bot_commands_and_synology_outgoing_webhook(client, isolated_db, monkeypatch):
    # Legacy command test runs with whitelist disabled (whitelist enforcement is tested in test_security_hardening.py)
    isolated_db.set_setting("bot_whitelist_enabled", "false")
    # Register a Synology channel with outgoing_token
    ch_res = client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "시놀로지 보안방",
            "enabled": True,
            "config": {
                "webhook_url": "https://nas.local:5001/webapi/entry.cgi?token=abc",
                "outgoing_token": "my-secret-syno-token",
                "verify_ssl": False,
            },
        },
    )
    assert ch_res.status_code == 201
    # Ensure secret is masked in API response
    assert "my-secret-syno-token" not in json.dumps(ch_res.json())

    # Invalid token rejected with 403
    bad = client.post("/api/webhooks/synology", data={"token": "wrong", "text": "/status"})
    assert bad.status_code == 403

    # Valid token returns Synology JSON {"text": "..."} when using a custom trigger prefix
    ok = client.post(
        "/api/webhooks/synology",
        data={"token": "my-secret-syno-token", "text": "!보안 /status", "trigger_word": "!보안"},
    )
    assert ok.status_code == 200
    assert "VulnWatch 시스템 현황" in ok.json()["text"]

    # When Synology trigger_word itself is a built-in command like "/asset", keep "/asset gpu1" intact!
    client.post(
        "/api/assets",
        json={"tag": "gpu1", "description": "GPU Server", "rpm_text": "openssl-3.0.7-27.el9.x86_64"},
    )
    ok_asset = client.post(
        "/api/webhooks/synology",
        data={"token": "my-secret-syno-token", "text": "/asset gpu1", "trigger_word": "/asset"},
    )
    assert ok_asset.status_code == 200
    assert "gpu1" in ok_asset.json()["text"]
    assert "알 수 없는 명령어" not in ok_asset.json()["text"]

    # Direct command handler check for /help and /asset
    help_msg = await handle_bot_command("/help", fmt="telegram")
    assert "/cve" in help_msg
    assert "/asset" in help_msg


@pytest.mark.asyncio
async def test_synology_rate_limit_spacing_and_411_retry(monkeypatch):
    import httpx
    from app.services.notifiers import synology as syno_mod

    syno_mod._HOST_LAST_SENT.clear()
    sleeps: list[float] = []

    async def fake_sleep(sec: float) -> None:
        sleeps.append(sec)

    monkeypatch.setattr(syno_mod.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(syno_mod, "SYNOLOGY_MIN_INTERVAL_SEC", 1.5)
    monkeypatch.setattr(syno_mod, "SYNOLOGY_RETRY_DELAYS", (2.0, 4.0))

    responses = [
        httpx.Response(200, json={"success": True}),
        httpx.Response(200, json={"success": False, "error": {"code": 411, "errors": "create post too fast"}}),
        httpx.Response(200, json={"success": True}),
    ]
    call_count = 0

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, data=None, headers=None):
            nonlocal call_count
            resp = responses[call_count]
            call_count += 1
            return resp

    monkeypatch.setattr(syno_mod.httpx, "AsyncClient", FakeAsyncClient)

    # First send to channel 1 succeeds immediately
    await syno_mod.send_synology_webhook("https://nas.example.com/webapi/entry.cgi?token=ch1", "msg 1")
    assert call_count == 1
    assert sleeps == []

    # Second send to channel 2 on same NAS host waits for spacing, hits 411 once, retries, and succeeds!
    await syno_mod.send_synology_webhook("https://nas.example.com/webapi/entry.cgi?token=ch2", "msg 2")
    assert call_count == 3
    assert any(s == 2.0 for s in sleeps)
    assert len(sleeps) >= 2


@pytest.mark.asyncio
async def test_platform_defaults_and_channel_override_api_and_dispatch(client, monkeypatch):
    from app.services import dispatcher as disp_mod

    # 1. Verify default delivery settings exist in /api/settings
    res = client.get("/api/settings")
    assert res.status_code == 200
    defaults = res.json()["channel_delivery_defaults"]
    assert defaults["synology"]["send_interval_sec"] == 2.5
    assert defaults["synology"]["retry_delay_sec"] == 3.0
    assert defaults["synology"]["max_retries"] == 3

    # 2. Update platform default for Synology via /api/settings
    upd = client.put(
        "/api/settings",
        json={
            "channel_delivery_defaults": {
                "synology": {"send_interval_sec": 4.0, "retry_delay_sec": 5.0, "max_retries": 4},
                "telegram": {"send_interval_sec": 1.2, "retry_delay_sec": 2.5, "max_retries": 3},
            }
        },
    )
    assert upd.status_code == 200
    new_defs = upd.json()["channel_delivery_defaults"]
    assert new_defs["synology"] == {"send_interval_sec": 4.0, "retry_delay_sec": 5.0, "max_retries": 4}
    assert new_defs["telegram"] == {"send_interval_sec": 1.2, "retry_delay_sec": 2.5, "max_retries": 3}

    # 3. Create a Synology channel without overrides -> inherits updated platform default
    ch_res = client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "보안봇",
            "enabled": True,
            "config": {
                "webhook_url": "https://nas.local:5001/webapi/entry.cgi?token=secret123",
                "verify_ssl": False,
            },
        },
    )
    assert ch_res.status_code == 201
    ch = ch_res.json()
    ch_id = ch["id"]
    assert ch["effective_delivery_policy"] == {
        "send_interval_sec": 4.0,
        "retry_delay_sec": 5.0,
        "max_retries": 4,
        "uses_override": False,
    }

    # 4. Apply partial per-channel override via PATCH -> only overridden fields change, secret preserved
    patch_res = client.patch(
        f"/api/channels/{ch_id}/delivery-policy",
        json={"send_interval_sec": 6.5, "retry_delay_sec": 8.0, "max_retries": None},
    )
    assert patch_res.status_code == 200
    patched = patch_res.json()
    assert patched["delivery_policy"] == {"send_interval_sec": 6.5, "retry_delay_sec": 8.0, "max_retries": None}
    assert patched["effective_delivery_policy"] == {
        "send_interval_sec": 6.5,
        "retry_delay_sec": 8.0,
        "max_retries": 4,
        "uses_override": True,
    }
    assert patched["config"]["webhook_url_set"] is True

    # 5. Dispatch passes resolved per-channel override into send_synology_webhook
    captured: list[dict] = []

    async def fake_send_synology(url, text, verify_ssl=False, **kwargs):
        captured.append({"url": url, "verify_ssl": verify_ssl, **kwargs})

    monkeypatch.setattr(disp_mod, "send_synology_webhook", fake_send_synology)
    live_ch = disp_mod.get_channel_by_id(ch_id)
    assert live_ch is not None
    send_res = await disp_mod.send_article_to_channel({**SAMPLE_ARTICLE, "id": None}, live_ch)
    assert send_res["status"] == "sent"
    assert len(captured) == 1
    assert captured[0]["url"] == "https://nas.local:5001/webapi/entry.cgi?token=secret123"
    assert captured[0]["send_interval_sec"] == 6.5
    assert captured[0]["retry_delay_sec"] == 8.0
    assert captured[0]["max_retries"] == 4

    # 6. Reset override back to platform default
    reset_res = client.patch(
        f"/api/channels/{ch_id}/delivery-policy",
        json={"send_interval_sec": None, "retry_delay_sec": None, "max_retries": None},
    )
    assert reset_res.status_code == 200
    assert reset_res.json()["effective_delivery_policy"] == {
        "send_interval_sec": 4.0,
        "retry_delay_sec": 5.0,
        "max_retries": 4,
        "uses_override": False,
    }


@pytest.mark.asyncio
async def test_custom_retry_schedule_across_all_notifiers(monkeypatch):
    import asyncio
    import httpx
    from app.services.notifiers import discord_bot as dc_mod
    from app.services.notifiers import synology as syno_mod
    from app.services.notifiers import telegram as tg_mod

    syno_mod._HOST_LAST_SENT.clear()
    tg_mod._BOT_LAST_SENT.clear()
    dc_mod._WEBHOOK_LAST_SENT.clear()

    sleeps: list[float] = []

    async def rec_sleep(sec: float) -> None:
        sleeps.append(sec)

    monkeypatch.setattr(asyncio, "sleep", rec_sleep)

    def _make_client_cls(responses):
        state = {"i": 0}

        class FakeClient:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def post(self, *args, **kwargs):
                resp = responses[state["i"]]
                state["i"] += 1
                return resp

        return FakeClient

    # Synology: fails twice with 411, succeeds on 3rd using custom base retry_delay_sec=4.5 -> 4.5s, 9.0s
    monkeypatch.setattr(
        syno_mod.httpx,
        "AsyncClient",
        _make_client_cls(
            [
                httpx.Response(200, json={"success": False, "error": {"code": 411, "errors": "create post too fast"}}),
                httpx.Response(200, json={"success": False, "error": {"code": 411, "errors": "create post too fast"}}),
                httpx.Response(200, json={"success": True}),
            ]
        ),
    )
    await syno_mod.send_synology_webhook(
        "https://nas.custom/webapi/entry.cgi?token=t1",
        "hello",
        send_interval_sec=0.0,
        retry_delay_sec=4.5,
        max_retries=2,
    )
    assert sleeps == [4.5, 9.0]

    # Telegram: HTTP 429 with retry_after=3 > configured 2.0, retries and succeeds
    sleeps.clear()
    monkeypatch.setattr(
        tg_mod.httpx,
        "AsyncClient",
        _make_client_cls(
            [
                httpx.Response(429, json={"ok": False, "description": "Too Many Requests", "parameters": {"retry_after": 3}}),
                httpx.Response(200, json={"ok": True, "result": {}}),
            ]
        ),
    )
    await tg_mod.send_telegram_message(
        "123:token",
        "10001",
        "<b>alert</b>",
        send_interval_sec=0.0,
        retry_delay_sec=2.0,
        max_retries=2,
    )
    assert sleeps == [3.0]

    # Discord: HTTP 429 with retry_after=1.5 < configured 3.5 -> uses configured 3.5s
    sleeps.clear()
    monkeypatch.setattr(
        dc_mod.httpx,
        "AsyncClient",
        _make_client_cls(
            [
                httpx.Response(429, json={"message": "rate limited", "retry_after": 1.5}),
                httpx.Response(204),
            ]
        ),
    )
    await dc_mod.send_discord_webhook(
        "https://discord.com/api/webhooks/1/abc",
        {"content": "alert"},
        send_interval_sec=0.0,
        retry_delay_sec=3.5,
        max_retries=1,
    )
    assert sleeps == [3.5]
