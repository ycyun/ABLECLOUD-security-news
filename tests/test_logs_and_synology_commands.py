from __future__ import annotations

import json

import pytest

from app.services.command_handler import handle_bot_command

SAMPLE_RSS_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Test Security Feed</title>
    <item>
      <title>OpenSSL Critical Security Advisory (CVE-2025-11111)</title>
      <link>https://www.boho.or.kr/kr/bbs/view.do?nttId=9999</link>
      <description>Remote code execution vulnerability in OpenSSL.</description>
      <pubDate>Thu, 11 Dec 2026 09:00:00 +0000</pubDate>
      <guid>test-guid-9999</guid>
    </item>
  </channel>
</rss>
"""


def test_auth_logs_record_setup_login_password_logout(isolated_db):
    from fastapi.testclient import TestClient
    from app.main import app

    isolated_db.set_setting("auth_enabled", "true")
    isolated_db.set_setting("trusted_proxy_cidrs", "127.0.0.1/32, ::1/128, 10.0.0.1/32")
    headers = {"X-Forwarded-For": "203.0.113.42, 10.0.0.1", "User-Agent": "VulnWatchTestBrowser/1.0"}

    async def trusted_proxy_app(scope, receive, send):
        if scope["type"] == "http":
            scope = dict(scope, client=("127.0.0.1", 50000))
        await app(scope, receive, send)

    with TestClient(trusted_proxy_app, headers={"X-Requested-With": "VulnWatch"}) as client:
        # 1. Setup admin
        res = client.post(
            "/api/auth/setup",
            json={"username": "secadmin", "password": "password123"},
            headers=headers,
        )
        assert res.status_code == 200

        # 2. Duplicate setup fails & logs failure
        dup = client.post(
            "/api/auth/setup",
            json={"username": "attacker", "password": "password123"},
            headers=headers,
        )
        assert dup.status_code == 400

        # 3. Logout
        lo = client.post("/api/auth/logout", headers=headers)
        assert lo.status_code == 200

        # 4. Failed login
        bad = client.post(
            "/api/auth/login",
            json={"username": "secadmin", "password": "wrong-password"},
            headers=headers,
        )
        assert bad.status_code == 401

        # 5. Successful login
        ok = client.post(
            "/api/auth/login",
            json={"username": "secadmin", "password": "password123"},
            headers=headers,
        )
        assert ok.status_code == 200

        # 6. Failed password change, then successful password change
        pw_fail = client.post(
            "/api/auth/change-password",
            json={"current_password": "wrong", "new_password": "newpass456"},
            headers=headers,
        )
        assert pw_fail.status_code == 400

        pw_ok = client.post(
            "/api/auth/change-password",
            json={"current_password": "password123", "new_password": "newpass456"},
            headers=headers,
        )
        assert pw_ok.status_code == 200

        # Query auth logs
        logs_res = client.get("/api/logs/auth")
        assert logs_res.status_code == 200
        logs = logs_res.json()
        assert len(logs) == 7

        # Check IP & User-Agent captured properly
        assert all(row["client_ip"] == "203.0.113.42" for row in logs)
        assert all("VulnWatchTestBrowser/1.0" in row["user_agent"] for row in logs)

        # Filter failed auth logs only
        failed_logs = client.get("/api/logs/auth?status=failed").json()
        assert len(failed_logs) == 3
        assert {r["event_type"] for r in failed_logs} == {"setup", "login", "change_password"}

        # Filter by event_type
        login_logs = client.get("/api/logs/auth?event_type=login").json()
        assert len(login_logs) == 2


def test_sync_logs_capture_success_and_error(client, monkeypatch):
    from app.services import rss_fetcher

    # Keep test offline & fast
    client.put("/api/settings", json={"auto_cve_enrich": False})

    # 1. Mock successful fetch for single feed sync
    async def fake_fetch_ok(url: str, timeout: float = 15.0) -> bytes:
        return SAMPLE_RSS_XML

    monkeypatch.setattr(rss_fetcher, "fetch_feed_xml", fake_fetch_ok)
    res_ok = client.post("/api/feeds/1/sync")
    assert res_ok.status_code == 200
    assert res_ok.json()["new_articles"] == 1

    # 2. Mock failed fetch for single feed sync
    async def fake_fetch_fail(url: str, timeout: float = 15.0) -> bytes:
        raise RuntimeError("Upstream RSS timeout")

    monkeypatch.setattr(rss_fetcher, "fetch_feed_xml", fake_fetch_fail)
    res_err = client.post("/api/feeds/1/sync")
    assert res_err.status_code == 200
    assert res_err.json()["status"] == "error"

    sync_logs = client.get("/api/logs/sync").json()
    assert len(sync_logs) == 2
    assert sync_logs[0]["status"] == "error"
    assert "Upstream RSS timeout" in sync_logs[0]["error_message"]
    assert sync_logs[0]["trigger_type"] == "manual_single"

    assert sync_logs[1]["status"] == "ok"
    assert sync_logs[1]["fetched_entries"] == 1
    assert sync_logs[1]["new_articles"] == 1
    assert sync_logs[1]["duration_ms"] >= 0

    # Filter by status=error
    err_only = client.get("/api/logs/sync?status=error").json()
    assert len(err_only) == 1


def test_audit_logs_track_mutations_and_mask_secrets(client):
    # 1. Create & delete feed
    f_res = client.post(
        "/api/feeds",
        json={"name": "Custom CERT", "source_group": "사용자 정의", "url": "https://example.com/rss.xml"},
    )
    assert f_res.status_code == 201
    feed_id = f_res.json()["id"]
    assert client.delete(f"/api/feeds/{feed_id}").status_code == 200

    # 2. Create asset profile
    a_res = client.post(
        "/api/assets",
        json={"tag": "v5.0.0-web", "description": "Web tier", "rpm_text": "nginx-1.24.0-1.el9.x86_64"},
    )
    assert a_res.status_code == 201

    # 3. Update settings with sensitive API key
    s_res = client.put(
        "/api/settings",
        json={"poll_interval_minutes": 20, "nvd_api_key": "super-secret-nvd-key-99999"},
    )
    assert s_res.status_code == 200

    # 4. Export DB
    db_res = client.get("/api/settings/db/export")
    assert db_res.status_code == 200

    audit_logs = client.get("/api/logs/audit").json()
    actions = [r["action"] for r in audit_logs]
    assert "feed.create" in actions
    assert "feed.delete" in actions
    assert "asset.create" in actions
    assert "settings.update" in actions
    assert "database.export" in actions

    # Ensure raw secret is never persisted in audit logs
    assert "super-secret-nvd-key-99999" not in json.dumps(audit_logs, ensure_ascii=False)

    # Filter audit logs by resource_type
    feed_audits = client.get("/api/logs/audit?resource_type=feed").json()
    assert len(feed_audits) >= 2
    assert all(r["resource_type"] == "feed" for r in feed_audits)

    # Summary & CSV/JSON export
    summary = client.get("/api/logs/summary").json()
    assert summary["audit"]["total"] >= 5

    csv_export = client.get("/api/logs/export?category=audit&format=csv")
    assert csv_export.status_code == 200
    assert "text/csv" in csv_export.headers["content-type"]
    assert "feed.create" in csv_export.text

    json_export = client.get("/api/logs/export?category=audit&format=json")
    assert json_export.status_code == 200
    assert isinstance(json_export.json(), list)

    # Clear audit logs (Phase 1 leaves a sentinel logs.clear audit entry)
    clr = client.delete("/api/logs/audit")
    assert clr.status_code == 200
    remaining_audits = client.get("/api/logs/audit").json()
    assert len(remaining_audits) == 1
    assert remaining_audits[0]["action"] == "logs.clear"


@pytest.mark.asyncio
async def test_synology_exclamation_commands_and_bot_command_logs(client, isolated_db):
    # Legacy command syntax test runs with whitelist disabled (whitelist enforcement is tested in test_security_hardening.py)
    isolated_db.set_setting("bot_whitelist_enabled", "false")
    # Register Synology channel with outgoing_token
    ch_res = client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "시놀로지 SOC",
            "enabled": True,
            "config": {
                "webhook_url": "https://nas.local:5001/webapi/entry.cgi?token=in123",
                "outgoing_token": "syno-out-token-777",
                "verify_ssl": False,
            },
        },
    )
    assert ch_res.status_code == 201

    # Register an asset profile
    client.post(
        "/api/assets",
        json={"tag": "ccvm-v4", "description": "CCVM", "rpm_text": "openssl-3.0.7-27.el9.x86_64"},
    )

    # 1. Rejected token is logged in bot_command_logs
    rej = client.post(
        "/api/webhooks/synology",
        data={"token": "bad-token", "text": "!status", "user_name": "intruder", "channel_name": "ops"},
    )
    assert rej.status_code == 403

    # 2. Synology `!help` returns `!` commands (NOT `/` commands)
    help_res = client.post(
        "/api/webhooks/synology",
        data={
            "token": "syno-out-token-777",
            "text": "!help",
            "trigger_word": "!",
            "user_name": "alice",
            "channel_name": "security-room",
        },
    )
    assert help_res.status_code == 200
    help_text = help_res.json()["text"]
    assert "!latest" in help_text
    assert "!urgent" in help_text
    assert "!search" in help_text
    assert "!cve" in help_text
    assert "!asset" in help_text
    assert "!status" in help_text
    assert "/latest" not in help_text
    assert "/cve" not in help_text

    # 3. Trigger word "!" with space ("! status") works
    spaced = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-out-token-777", "text": "! status", "trigger_word": "!", "user_name": "bob"},
    )
    assert spaced.status_code == 200
    assert "VulnWatch 시스템 현황" in spaced.json()["text"]

    # 4. Trigger word "!asset" keeps "!asset ccvm-v4" intact
    asset_res = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-out-token-777", "text": "!asset ccvm-v4", "trigger_word": "!asset", "user_name": "alice"},
    )
    assert asset_res.status_code == 200
    assert "ccvm-v4" in asset_res.json()["text"]

    # 5. Missing argument prompts use `!` prefix for Synology
    no_kw = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-out-token-777", "text": "!search", "trigger_word": "!"},
    )
    assert "!search Apache" in no_kw.json()["text"]

    no_cve = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-out-token-777", "text": "!cve", "trigger_word": "!"},
    )
    assert "!cve CVE-2024-3094" in no_cve.json()["text"]

    list_assets = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-out-token-777", "text": "!asset", "trigger_word": "!"},
    )
    assert "!asset <태그>" in list_assets.json()["text"]

    # 6. Custom trigger "!보안" alone shows `!` help text
    custom_only = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-out-token-777", "text": "!보안", "trigger_word": "!보안"},
    )
    assert custom_only.status_code == 200
    assert "!latest" in custom_only.json()["text"]

    # 7. Telegram still uses `/` prefix
    tg_help = await handle_bot_command("/help", fmt="telegram")
    assert "/latest" in tg_help
    assert "/cve" in tg_help
    assert "!latest" not in tg_help

    # 8. Verify bot_command_logs captured both rejected and ok calls
    bot_logs = client.get("/api/logs/bot-commands").json()
    assert len(bot_logs) == 8
    rejected = client.get("/api/logs/bot-commands?status=rejected").json()
    assert len(rejected) == 1
    assert rejected[0]["sender"] == "intruder"
    assert rejected[0]["platform"] == "synology"

    ok_logs = client.get("/api/logs/bot-commands?status=ok&platform=synology").json()
    assert len(ok_logs) == 7
    assert any(r["command"] == "asset" and r["sender"] == "alice" for r in ok_logs)

    summary = client.get("/api/logs/summary").json()
    assert summary["bot_commands"]["total"] == 8
    assert summary["bot_commands"]["issues"] == 1
