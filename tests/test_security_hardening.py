from __future__ import annotations

import gzip
import json
import os
import socket
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.database import db
from app.main import app
from app.network_policy import (
    OutboundPolicyError,
    is_ip_allowed_outbound,
    normalize_cidr_setting,
    parse_ip_cidr_list,
    safe_async_request,
    validate_outbound_url,
)
from app.security import (
    decrypt_secret,
    decrypt_secret_safe,
    encrypt_secret,
    read_upload_with_limit,
    redact_sensitive_urls,
    sanitize_csv_cell,
    sanitize_http_url,
)
from app.services import advisory_parser, cve_service, rss_fetcher, summarizer
from app.services.activity_logger import record_bot_command_log, record_sync_log
from app.services.command_handler import handle_bot_command
from app.services.notifiers.discord_bot import build_discord_article_payload, handle_discord_message
from app.services.notifiers.synology import build_synology_article_text
from app.services.notifiers.telegram import build_telegram_article_html, process_telegram_update


def _make_peer_client(peer_ip: str, *, csrf: bool = True, base_url: str = "http://testserver") -> TestClient:
    async def peer_asgi_app(scope, receive, send):
        if scope["type"] == "http":
            scope = dict(scope, client=(peer_ip, 51234))
        await app(scope, receive, send)

    headers = {"X-Requested-With": "VulnWatch"} if csrf else {}
    return TestClient(peer_asgi_app, base_url=base_url, headers=headers)


# =====================================================================
# R1: Outbound & Inbound CIDR/IP Blocklist Policy
# =====================================================================


def test_cidr_parser_formats_and_invalid_tokens():
    nets = parse_ip_cidr_list("[192.168.0.0/24, 192.168.2.0/24, 10.10.0.1, 211.211.3.4]")
    assert [str(n) for n in nets] == [
        "192.168.0.0/24",
        "192.168.2.0/24",
        "10.10.0.1/32",
        "211.211.3.4/32",
    ]

    assert normalize_cidr_setting('["192.168.0.0/24", "10.10.0.1"]') == "192.168.0.0/24, 10.10.0.1/32"
    assert normalize_cidr_setting("192.168.1.0/24\n211.211.3.4") == "192.168.1.0/24, 211.211.3.4/32"
    assert normalize_cidr_setting(["10.0.0.0/8", "172.16.0.1"]) == "10.0.0.0/8, 172.16.0.1/32"
    assert parse_ip_cidr_list("") == []
    assert parse_ip_cidr_list(None) == []

    for bad in ("not-an-ip", "999.999.999.999", "192.168.1.0/99"):
        with pytest.raises(ValueError):
            parse_ip_cidr_list(bad)


def test_outbound_ssrf_always_blocked_and_allowlist_precedence(isolated_db):
    # Even with permissive allowlist, cloud metadata / unspecified / multicast / link-local remain ALWAYS blocked
    overly_broad_allow = "0.0.0.0/0, 169.254.0.0/16, ::/0"
    for ip in ("169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1", "::ffff:169.254.169.254", "::"):
        ok, reason = is_ip_allowed_outbound(ip, allowed_cidrs=overly_broad_allow)
        assert ok is False, f"{ip} should always be blocked"
        assert reason == "always_blocked"

    with pytest.raises(OutboundPolicyError):
        validate_outbound_url("http://metadata.google.internal/computeMetadata/v1/")

    # Default blocked private ranges
    for priv in ("127.0.0.1", "10.0.0.5", "172.16.1.2", "192.168.1.50", "::1", "::ffff:192.168.1.50"):
        ok, reason = is_ip_allowed_outbound(priv)
        assert ok is False
        assert reason == "outbound_blocked"

    # Public IP allowed
    assert is_ip_allowed_outbound("8.8.8.8") == (True, "public_ok")

    # Explicit outbound_allowed_cidrs permits internal NAS/Ollama while preserving always-blocked checks
    isolated_db.set_setting("outbound_allowed_cidrs", "192.168.2.0/24, 127.0.0.1/32")
    assert is_ip_allowed_outbound("192.168.2.10") == (True, "allowed_exception")
    assert is_ip_allowed_outbound("127.0.0.1") == (True, "allowed_exception")
    assert is_ip_allowed_outbound("192.168.3.10")[0] is False
    assert is_ip_allowed_outbound("169.254.169.254")[0] is False


def test_outbound_dns_resolution_and_crud_ssrf_rejection(client, monkeypatch):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "evil-rebind.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]
        if host == "internal-ssrf.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.10.10.10", 80))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    with pytest.raises(OutboundPolicyError):
        validate_outbound_url("https://evil-rebind.example.com/feed.xml")
    with pytest.raises(OutboundPolicyError):
        validate_outbound_url("https://internal-ssrf.example.com/feed.xml")
    assert validate_outbound_url("https://public.example.com/feed.xml") == "https://public.example.com/feed.xml"

    # API CRUD rejects SSRF URLs on feeds & channels
    feed_bad = client.post(
        "/api/feeds",
        json={"name": "Bad SSRF", "source_group": "test", "url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert feed_bad.status_code == 400

    feed_dns_bad = client.post(
        "/api/feeds",
        json={"name": "DNS SSRF", "source_group": "test", "url": "https://internal-ssrf.example.com/rss"},
    )
    assert feed_dns_bad.status_code == 400

    ch_bad = client.post(
        "/api/channels",
        json={
            "platform": "discord",
            "name": "SSRF Hook",
            "enabled": True,
            "config": {"webhook_url": "http://127.0.0.1:9000/hook"},
        },
    )
    assert ch_bad.status_code == 400


@pytest.mark.asyncio
async def test_safe_async_request_redirect_hop_limit_and_5mb_cap(isolated_db, monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    # 1. Redirect to metadata / private IP is aborted
    class RedirectToPrivateClient:
        async def request(self, method, url, **kwargs):
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data"})

    with pytest.raises(OutboundPolicyError):
        await safe_async_request("GET", "https://public.example.com/start", client=RedirectToPrivateClient())

    # 2. >5 redirect hops aborts
    class InfiniteRedirectClient:
        async def request(self, method, url, **kwargs):
            return httpx.Response(302, headers={"location": "https://public.example.com/next"})

    with pytest.raises(OutboundPolicyError):
        await safe_async_request("GET", "https://public.example.com/0", client=InfiniteRedirectClient(), max_redirects=5)

    # 3. >5MB response aborts cleanly (both stream and non-stream)
    class HugeResponseClient:
        async def request(self, method, url, **kwargs):
            return httpx.Response(200, content=b"A" * (5 * 1024 * 1024 + 1))

    with pytest.raises(OutboundPolicyError):
        await safe_async_request("GET", "https://public.example.com/huge", client=HugeResponseClient())

    # 4. Ollama list_ollama_models fails safely on SSRF URL
    res = await summarizer.list_ollama_models("http://169.254.169.254:11434")
    assert res["ok"] is False
    assert res["models"] == []


@pytest.mark.asyncio
async def test_advisory_parser_strict_boho_host_validation(isolated_db, monkeypatch):
    assert advisory_parser.is_allowed_boho_url("https://www.boho.or.kr/kr/bbs/view.do?nttId=1") is True
    assert advisory_parser.is_allowed_boho_url("https://boho.or.kr/kr/bbs/view.do?nttId=1") is True
    assert advisory_parser.is_allowed_boho_url("https://evilboho.or.kr/phish") is False
    assert advisory_parser.is_allowed_boho_url("https://boho.or.kr.attacker.com/phish") is False
    assert advisory_parser.is_allowed_boho_url("javascript:alert(1)") is False

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("210.104.1.10", 443))],
    )

    called_urls: list[str] = []

    class RedirectOffHostClient:
        async def request(self, method, url, **kwargs):
            called_urls.append(url)
            return httpx.Response(302, headers={"location": "https://attacker.example.com/payload"})

    # Non-boho URL is never fetched; boho URL redirecting off-host is aborted without following to attacker
    rows = await advisory_parser.fetch_boho_affected_products(
        "CVE-2026-1111",
        [
            {"link": "https://attacker.example.com/fake", "title": "Fake"},
            {"link": "https://www.boho.or.kr/kr/bbs/view.do?nttId=123", "title": "Real"},
        ],
        client=RedirectOffHostClient(),
    )
    assert rows == []
    assert called_urls == ["https://www.boho.or.kr/kr/bbs/view.do?nttId=123"]


def test_inbound_ip_blocklist_health_bypass_and_trusted_proxy(isolated_db):
    isolated_db.set_setting("inbound_blocked_cidrs", "203.0.113.0/24")

    # 1. Untrusted peer (198.51.100.10) spoofing CF-Connecting-IP -> proxy header IGNORED -> allowed
    with _make_peer_client("198.51.100.10") as untrusted_client:
        res_ok = untrusted_client.get("/api/stats", headers={"CF-Connecting-IP": "203.0.113.99"})
        assert res_ok.status_code == 200

    # 2. Trusted proxy peer (127.0.0.1) forwarding blocked client IP -> 403 Forbidden (with security headers!)
    with _make_peer_client("127.0.0.1") as trusted_client:
        blocked_cf = trusted_client.get("/api/stats", headers={"CF-Connecting-IP": "203.0.113.5"})
        assert blocked_cf.status_code == 403
        assert blocked_cf.headers.get("x-frame-options") == "DENY"
        assert blocked_cf.headers.get("x-content-type-options") == "nosniff"
        assert "default-src 'self'" in blocked_cf.headers.get("content-security-policy", "")

        # Right-to-left X-Forwarded-For honors right-most untrusted IP even if left-most is spoofed
        blocked_xff = trusted_client.get("/api/stats", headers={"X-Forwarded-For": "8.8.8.8, 203.0.113.77"})
        assert blocked_xff.status_code == 403

        # /api/health MUST remain reachable even from blocked IP
        health_res = trusted_client.get("/api/health", headers={"CF-Connecting-IP": "203.0.113.5"})
        assert health_res.status_code == 200


def test_settings_cidr_and_ollama_url_validation(client):
    # Saving General Settings with default localhost Ollama URL while Ollama is disabled MUST succeed
    res_general = client.put(
        "/api/settings",
        json={
            "poll_interval_minutes": 25,
            "ollama_enabled": False,
            "ollama_base_url": "http://localhost:11434",
            "outbound_allowed_cidrs": "[192.168.0.0/24, 192.168.2.0/24, 10.10.0.1, 211.211.3.4]",
        },
    )
    assert res_general.status_code == 200
    body = res_general.json()
    assert body["poll_interval_minutes"] == 25
    assert body["outbound_allowed_cidrs"] == "192.168.0.0/24, 192.168.2.0/24, 10.10.0.1/32, 211.211.3.4/32"

    # Invalid CIDR rejected with 400
    bad_cidr = client.put("/api/settings", json={"inbound_blocked_cidrs": "not-a-cidr"})
    assert bad_cidr.status_code == 400

    # Enabling Ollama pointing at loopback without loopback in outbound_allowed_cidrs fails 400
    bad_ollama = client.put(
        "/api/settings",
        json={"ollama_enabled": True, "ollama_base_url": "http://127.0.0.1:11434"},
    )
    assert bad_ollama.status_code == 400

    # Adding 127.0.0.1/32 to outbound_allowed_cidrs permits enabling local Ollama
    ok_ollama = client.put(
        "/api/settings",
        json={
            "ollama_enabled": True,
            "ollama_base_url": "http://127.0.0.1:11434",
            "outbound_allowed_cidrs": "127.0.0.1/32",
        },
    )
    assert ok_ollama.status_code == 200


# =====================================================================
# R2: Bot Command User ID Whitelist & Admin Approval Queue
# =====================================================================


@pytest.mark.asyncio
async def test_bot_whitelist_across_telegram_discord_synology_and_immediate_approval(client, isolated_db):
    # Ensure default whitelist is enabled
    assert isolated_db.get_setting("bot_whitelist_enabled", "true") == "true"

    # Create asset with sensitive package/tag to verify zero data leakage to pending/blocked users
    a_res = client.post(
        "/api/assets",
        json={"tag": "secret-prod-tag", "rpm_text": "openssl-3.0.7-1.el9.x86_64"},
    )
    assert a_res.status_code == 201

    # --- 1. Telegram (from.id) ---
    tg_sent: list[dict] = []

    class FakeTgClient:
        async def post(self, url, json=None, **kwargs):
            tg_sent.append(json or {})
            return httpx.Response(200, json={"ok": True, "result": {}})

    tg_update = {
        "message": {
            "text": "/asset secret-prod-tag",
            "chat": {"id": 555001},
            "from": {"id": 9001, "username": "tg_new", "first_name": "Kim"},
        }
    }
    await process_telegram_update(tg_update, FakeTgClient(), "https://api.telegram.org/bottok")
    assert len(tg_sent) == 1
    assert "9001" in tg_sent[0]["text"]
    assert "secret-prod-tag" not in tg_sent[0]["text"]
    assert "openssl" not in tg_sent[0]["text"]

    # 2nd attempt within 60s cooldown suppresses duplicate notice
    await process_telegram_update(tg_update, FakeTgClient(), "https://api.telegram.org/bottok")
    assert len(tg_sent) == 1

    # Approve via /api/bot-users -> takes effect IMMEDIATELY without restarting poller
    tg_row = client.get("/api/bot-users?platform=telegram").json()["items"][0]
    assert tg_row["status"] == "pending"
    assert tg_row["attempt_count"] == 2
    assert client.patch(f"/api/bot-users/{tg_row['id']}", json={"status": "approved"}).status_code == 200

    await process_telegram_update(tg_update, FakeTgClient(), "https://api.telegram.org/bottok")
    assert len(tg_sent) == 2
    assert "secret-prod-tag" in tg_sent[1]["text"]

    # Block -> silent rejection
    assert client.patch(f"/api/bot-users/{tg_row['id']}", json={"status": "blocked"}).status_code == 200
    await process_telegram_update(tg_update, FakeTgClient(), "https://api.telegram.org/bottok")
    assert len(tg_sent) == 2

    # --- 2. Discord (author.id) ---
    dc_replies: list[str] = []

    async def fake_dc_send(msg: str):
        dc_replies.append(msg)

    dc_msg = SimpleNamespace(
        author=SimpleNamespace(id=8001, name="dc_new", display_name="Park"),
        content="!asset secret-prod-tag",
        channel=SimpleNamespace(id=77, name="sec-ops"),
    )
    await handle_discord_message(dc_msg, bot_user=object(), send_fn=fake_dc_send)
    assert len(dc_replies) == 1
    assert "8001" in dc_replies[0]
    assert "secret-prod-tag" not in dc_replies[0]

    # Cooldown suppresses 2nd reply
    await handle_discord_message(dc_msg, bot_user=object(), send_fn=fake_dc_send)
    assert len(dc_replies) == 1

    dc_row = client.get("/api/bot-users?platform=discord").json()["items"][0]
    assert client.patch(f"/api/bot-users/{dc_row['id']}", json={"status": "approved"}).status_code == 200
    await handle_discord_message(dc_msg, bot_user=object(), send_fn=fake_dc_send)
    assert len(dc_replies) == 2
    assert "secret-prod-tag" in dc_replies[1]

    assert client.patch(f"/api/bot-users/{dc_row['id']}", json={"status": "blocked"}).status_code == 200
    await handle_discord_message(dc_msg, bot_user=object(), send_fn=fake_dc_send)
    assert len(dc_replies) == 2

    # --- 3. Synology Chat (user_id strictly; no user_name fallback) ---
    ch_res = client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "Syno Whitelist Room",
            "enabled": True,
            "config": {
                "webhook_url": "https://nas.local:5001/webapi/entry.cgi?token=in1",
                "outgoing_token": "syno-wl-token",
                "verify_ssl": False,
            },
        },
    )
    assert ch_res.status_code == 201

    # Missing user_id with only user_name must NOT authenticate or fall back to user_name
    no_uid = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-wl-token", "text": "!asset secret-prod-tag", "user_name": "admin"},
    )
    assert no_uid.status_code == 403

    # Unlisted user_id auto-registers as pending, replies with polite notice (no asset leak), cooldown suppresses 2nd
    syno_pending_1 = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-wl-token", "text": "!asset secret-prod-tag", "user_id": "syno-u1", "user_name": "alice"},
    )
    assert syno_pending_1.status_code == 200
    assert "syno-u1" in syno_pending_1.json()["text"]
    assert "secret-prod-tag" not in syno_pending_1.json()["text"]

    syno_pending_2 = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-wl-token", "text": "!asset secret-prod-tag", "user_id": "syno-u1", "user_name": "alice"},
    )
    assert syno_pending_2.status_code == 200
    assert syno_pending_2.json() == {}

    syno_row = client.get("/api/bot-users?platform=synology").json()["items"][0]
    assert client.patch(f"/api/bot-users/{syno_row['id']}", json={"status": "approved"}).status_code == 200

    syno_ok = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-wl-token", "text": "!asset secret-prod-tag", "user_id": "syno-u1", "user_name": "alice"},
    )
    assert syno_ok.status_code == 200
    assert "secret-prod-tag" in syno_ok.json()["text"]

    assert client.patch(f"/api/bot-users/{syno_row['id']}", json={"status": "blocked"}).status_code == 200
    syno_blocked = client.post(
        "/api/webhooks/synology",
        data={"token": "syno-wl-token", "text": "!asset secret-prod-tag", "user_id": "syno-u1", "user_name": "alice"},
    )
    assert syno_blocked.status_code == 403


def test_bot_users_crud_and_audit_logs(client):
    created = client.post(
        "/api/bot-users",
        json={
            "platform": "telegram",
            "user_id": "123456789",
            "status": "approved",
            "username": "soc_lead",
            "display_name": "SOC Lead",
            "note": "Primary analyst",
        },
    )
    assert created.status_code == 201
    uid = created.json()["id"]

    listing = client.get("/api/bot-users?status=approved&platform=telegram").json()
    assert listing["counts"]["approved"] == 1
    assert listing["items"][0]["user_id"] == "123456789"

    patched = client.patch(f"/api/bot-users/{uid}", json={"status": "blocked", "note": "Revoked"})
    assert patched.status_code == 200
    assert patched.json()["status"] == "blocked"
    assert patched.json()["note"] == "Revoked"

    assert client.delete(f"/api/bot-users/{uid}").status_code == 200
    assert client.delete(f"/api/bot-users/{uid}").status_code == 404
    assert client.patch(f"/api/bot-users/{uid}", json={"status": "approved"}).status_code == 404

    actions = [a["action"] for a in client.get("/api/logs/audit").json()]
    assert "bot_user.create" in actions
    assert "bot_user.update" in actions
    assert "bot_user.delete" in actions


# =====================================================================
# R3: Auth, Session, CSRF, Headers, Encryption, Redaction, CSV, Upload
# =====================================================================


def test_auth_setup_password_min_legacy_login_and_dummy_scrypt(client, isolated_db, monkeypatch):
    isolated_db.set_setting("auth_enabled", "true")

    # Setup rejects <10 char password
    short_setup = client.post("/api/auth/setup", json={"username": "admin1", "password": "short99"})
    assert short_setup.status_code == 422

    # Direct setup succeeds without any setup token when >=10 chars
    ok_setup = client.post("/api/auth/setup", json={"username": "admin1", "password": "ValidPassword10!"})
    assert ok_setup.status_code == 200

    # Change-password rejects <10 char new_password
    short_pw = client.post(
        "/api/auth/change-password",
        json={"current_password": "ValidPassword10!", "new_password": "short"},
    )
    assert short_pw.status_code == 422

    # Legacy user with <10 char password stored in DB can still log in
    isolated_db.create_user("legacy_op", "old7ch")
    client.post("/api/auth/logout")
    legacy_login = client.post("/api/auth/login", json={"username": "legacy_op", "password": "old7ch"})
    assert legacy_login.status_code == 200

    # Missing username login executes dummy scrypt verification to mitigate timing side-channel
    from app import security as sec_mod

    verify_calls = 0
    orig_verify = sec_mod.verify_password

    def spy_verify(password: str, password_hash: str, salt: str) -> bool:
        nonlocal verify_calls
        verify_calls += 1
        return orig_verify(password, password_hash, salt)

    monkeypatch.setattr(sec_mod, "verify_password", spy_verify)
    miss_res = client.post("/api/auth/login", json={"username": "nonexistent_user", "password": "anypassword"})
    assert miss_res.status_code == 401
    assert verify_calls == 1


def test_auth_bruteforce_rate_limit_and_bucket_isolation(client, isolated_db):
    isolated_db.set_setting("auth_enabled", "true")
    assert client.post("/api/auth/setup", json={"username": "alice", "password": "AlicePassword123!"}).status_code == 200
    isolated_db.create_user("bob", "BobPassword123!")
    client.post("/api/auth/logout")

    # 8 wrong attempts for alice -> 9th returns 429 with Retry-After
    for _ in range(8):
        r = client.post("/api/auth/login", json={"username": "alice", "password": "wrong"})
        assert r.status_code == 401
    locked = client.post("/api/auth/login", json={"username": "alice", "password": "AlicePassword123!"})
    assert locked.status_code == 429
    assert int(locked.headers.get("retry-after", "0")) >= 1

    # Bob on same IP succeeds (user bucket independent until IP limit 15), and Bob's success does NOT reset IP bucket
    assert client.post("/api/auth/login", json={"username": "bob", "password": "BobPassword123!"}).status_code == 200
    # Change-password brute force is also rate-limited
    for _ in range(7):
        r = client.post("/api/auth/change-password", json={"current_password": "wrong", "new_password": "BobNewPass123!"})
        if r.status_code == 429:
            break
    ip_locked = client.post("/api/auth/login", json={"username": "bob", "password": "BobPassword123!"})
    assert ip_locked.status_code == 429


def test_token_version_invalidation_user_deletion_and_https_secure_cookie(isolated_db):
    isolated_db.set_setting("auth_enabled", "true")
    with _make_peer_client("127.0.0.1") as c1, _make_peer_client("127.0.0.1") as c2:
        assert c1.post("/api/auth/setup", json={"username": "secop", "password": "InitialPass123!"}).status_code == 200
        assert c2.post("/api/auth/login", json={"username": "secop", "password": "InitialPass123!"}).status_code == 200
        assert c1.get("/api/feeds").status_code == 200
        assert c2.get("/api/feeds").status_code == 200

        # Password change updates token_version: c1 gets new cookie, c2's old cookie is invalidated
        cp = c1.post(
            "/api/auth/change-password",
            json={"current_password": "InitialPass123!", "new_password": "UpdatedPass456!"},
        )
        assert cp.status_code == 200
        assert c1.get("/api/feeds").status_code == 200
        assert c2.get("/api/feeds").status_code == 401

        # /api/auth/logout-all invalidates all sessions including c1
        assert c1.post("/api/auth/logout-all").status_code == 200
        # Re-check with manually captured cookie before logout-all by logging in fresh and bumping
        assert c2.post("/api/auth/login", json={"username": "secop", "password": "UpdatedPass456!"}).status_code == 200
        saved_cookie = c2.cookies.get("vw_session")
        assert c2.post("/api/auth/logout-all").status_code == 200
        c2.cookies.set("vw_session", saved_cookie)
        assert c2.get("/api/feeds").status_code == 401

        # DB restore invalidates pre-restore session
        assert c1.post("/api/auth/login", json={"username": "secop", "password": "UpdatedPass456!"}).status_code == 200
        backup = c1.get("/api/settings/db/export").content
        pre_restore_cookie = c1.cookies.get("vw_session")
        imp = c1.post(
            "/api/settings/db/import",
            files={"file": ("backup.db", backup, "application/octet-stream")},
        )
        assert imp.status_code == 200
        c1.cookies.set("vw_session", pre_restore_cookie)
        assert c1.get("/api/feeds").status_code == 401

        # HTTPS request sets Secure cookie attribute and HSTS header
        https_login = c1.post(
            "/api/auth/login",
            json={"username": "secop", "password": "UpdatedPass456!"},
            headers={"X-Forwarded-Proto": "https"},
        )
        assert https_login.status_code == 200
        set_cookie = https_login.headers.get("set-cookie", "").lower()
        assert "secure" in set_cookie
        assert "httponly" in set_cookie
        assert "strict-transport-security" in https_login.headers

        # Deleting user row invalidates active session via require_auth
        with isolated_db.connection() as conn:
            conn.execute("DELETE FROM users")
        assert c1.get("/api/feeds").status_code == 401


def test_csrf_protection_origin_proxy_and_webhook_exemption(isolated_db):
    # Missing X-Requested-With -> 403 on /api/* mutations
    with _make_peer_client("198.51.100.5", csrf=False) as no_csrf:
        res = no_csrf.post("/api/assets", json={"tag": "bad", "rpm_text": "openssl-1.0"})
        assert res.status_code == 403
        assert "x-frame-options" in res.headers

        # Webhooks are exempt from CSRF header check (returns 403 for missing channel token, not CSRF error)
        wh = no_csrf.post("/api/webhooks/synology", data={"token": "none", "text": "!status"})
        assert wh.status_code == 403
        assert "CSRF" not in wh.json()["detail"]

    # Mismatched Origin / Referer -> 403 even with X-Requested-With
    with _make_peer_client("198.51.100.5", csrf=True) as untrusted:
        assert untrusted.post(
            "/api/assets",
            json={"tag": "t1", "rpm_text": ""},
            headers={"Origin": "https://evil.example.com"},
        ).status_code == 403
        assert untrusted.post(
            "/api/assets",
            json={"tag": "t2", "rpm_text": ""},
            headers={"Referer": "https://evil.example.com/pwn"},
        ).status_code == 403
        # Untrusted peer cannot spoof X-Forwarded-Host to bypass Origin check
        assert untrusted.post(
            "/api/assets",
            json={"tag": "t3", "rpm_text": ""},
            headers={"X-Forwarded-Host": "spoofed.local", "Origin": "https://spoofed.local"},
        ).status_code == 403

    # Trusted proxy peer honoring X-Forwarded-Host
    with _make_peer_client("127.0.0.1", csrf=True) as proxy_client:
        ok = proxy_client.post(
            "/api/assets",
            json={"tag": "proxied-ok", "rpm_text": ""},
            headers={"X-Forwarded-Host": "vuln.example.com", "Origin": "https://vuln.example.com"},
        )
        assert ok.status_code == 201


def test_security_headers_docs_disabled_and_spa_404(client):
    for path in ("/", "/api/health", "/api/does-not-exist"):
        resp = client.get(path)
        assert resp.headers.get("x-frame-options") == "DENY"
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
        assert resp.headers.get("permissions-policy") == "camera=(), microphone=(), geolocation=()"
        csp = resp.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp

    # Swagger/OpenAPI disabled by default
    for doc_path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(doc_path).status_code == 404

    # Unknown non-SPA paths return 404, not index.html
    for unknown in ("/favicon.ico", "/robots.txt", "/random-unknown-route"):
        assert client.get(unknown).status_code == 404


@pytest.mark.asyncio
async def test_javascript_link_sanitization_rss_cve_and_notifiers(isolated_db):
    assert sanitize_http_url("https://example.com/a?x=1") == "https://example.com/a?x=1"
    assert sanitize_http_url("javascript:alert(1)") == ""
    assert sanitize_http_url("data:text/html,<script>alert(1)</script>") == ""
    assert sanitize_http_url("vbscript:msgbox(1)") == ""

    malicious_rss = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><item>
      <title>Malicious Link Advisory (CVE-2026-7777)</title>
      <link>javascript:alert(document.cookie)</link>
      <guid>js-xss-1</guid>
      <description>Test XSS</description>
    </item></channel></rss>"""
    entries = rss_fetcher.parse_rss_xml(malicious_rss)
    assert entries[0]["link"] == ""

    art = {
        "title": "XSS Test",
        "link": "javascript:alert(1)",
        "source_group": "test",
        "published_at": "2026-12-12T00:00:00",
        "affected_assets": [],
    }
    assert "javascript:" not in build_telegram_article_html(art)
    dc = build_discord_article_payload(art)
    assert dc["embeds"][0]["url"] is None
    assert "javascript:" not in build_synology_article_text(art)

    # Pre-existing malicious link in DB is sanitized in bot command output
    with isolated_db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        conn.execute(
            """
            INSERT INTO articles (feed_id, guid_hash, title, link, raw_summary, cve_ids, published_at, fetched_at)
            VALUES (?, 'bad-link-1', 'Bad Link Advisory', 'javascript:alert(1)', 'desc', 'CVE-2026-7777', '2026-12-12T00:00:00', '2026-12-12T00:00:00')
            """,
            (feed_id,),
        )
    bot_out = await handle_bot_command("/latest", fmt="telegram")
    assert "javascript:" not in bot_out

    # NVD parser drops non-http(s) reference URLs
    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-7777",
                    "descriptions": [{"lang": "en", "value": "desc"}],
                    "references": [
                        {"url": "javascript:alert(1)"},
                        {"url": "https://vendor.example.com/advisory"},
                    ],
                }
            }
        ]
    }
    parsed = cve_service.parse_nvd_response("CVE-2026-7777", nvd_payload)
    assert parsed is not None
    assert parsed["references"] == ["https://vendor.example.com/advisory"]


def test_secret_encryption_tampering_migration_and_key_permissions(client, isolated_db):
    secret_val = "123456:ABC-DEF_한글시크릿"
    enc = encrypt_secret(secret_val)
    assert enc.startswith("enc:v1:")
    assert secret_val not in enc
    assert decrypt_secret(enc) == secret_val
    assert encrypt_secret(enc) == enc  # idempotent
    assert decrypt_secret("legacy-plaintext") == "legacy-plaintext"

    # Tampered ciphertext/tag fails strict decrypt_secret, returns "" via decrypt_secret_safe
    tampered = enc[:-4] + ("AAAA" if enc[-4:] != "AAAA" else "BBBB")
    with pytest.raises(ValueError):
        decrypt_secret(tampered)
    assert decrypt_secret_safe(tampered) == ""

    # Key file permissions check
    key_file = settings.data_dir / ".secret_key"
    assert key_file.is_file()
    if os.name == "posix":
        assert (key_file.stat().st_mode & 0o777) == 0o600

    # Plaintext secrets in DB are migrated to enc:v1: on init_db()
    with isolated_db.connection() as conn:
        conn.execute("INSERT OR REPLACE INTO app_settings (key, value) VALUES ('nvd_api_key', 'plain-nvd-key-123')")
        conn.execute(
            """
            INSERT INTO channels (platform, name, enabled, config_json, created_at, updated_at)
            VALUES ('telegram', 'Legacy TG', 1, ?, '2026-12-12T00:00:00', '2026-12-12T00:00:00')
            """,
            (json.dumps({"bot_token": "999:legacy-tg-token", "chat_ids": "1001"}),),
        )
    isolated_db.init_db()
    with isolated_db.connection() as conn:
        stored_nvd = conn.execute("SELECT value FROM app_settings WHERE key = 'nvd_api_key'").fetchone()["value"]
        stored_cfg = json.loads(
            conn.execute("SELECT config_json FROM channels WHERE name = 'Legacy TG'").fetchone()["config_json"]
        )
    assert stored_nvd.startswith("enc:v1:")
    assert decrypt_secret(stored_nvd) == "plain-nvd-key-123"
    assert stored_cfg["bot_token"].startswith("enc:v1:")
    assert decrypt_secret(stored_cfg["bot_token"]) == "999:legacy-tg-token"

    # PATCH delivery-policy preserves encrypted secrets in channels.config_json
    with isolated_db.connection() as conn:
        ch_id = conn.execute("SELECT id FROM channels WHERE name = 'Legacy TG'").fetchone()["id"]
    patch_res = client.patch(
        f"/api/channels/{ch_id}/delivery-policy",
        json={"send_interval_sec": 3.0, "retry_delay_sec": 4.0, "max_retries": 2},
    )
    assert patch_res.status_code == 200
    with isolated_db.connection() as conn:
        after_cfg = json.loads(
            conn.execute("SELECT config_json FROM channels WHERE id = ?", (ch_id,)).fetchone()["config_json"]
        )
    assert after_cfg["bot_token"].startswith("enc:v1:")
    assert decrypt_secret(after_cfg["bot_token"]) == "999:legacy-tg-token"


def test_delivery_logs_redaction_and_csv_formula_escaping(client, isolated_db):
    raw_err = (
        "Post failed https://api.telegram.org/bot123456:SECRET_TOK/sendMessage "
        "and https://discord.com/api/webhooks/9988/super-secret-hook "
        "and https://nas.local/hook?token=syno999&api_key=nvd888"
    )
    redacted = redact_sensitive_urls(raw_err)
    assert "SECRET_TOK" not in redacted
    assert "super-secret-hook" not in redacted
    assert "syno999" not in redacted
    assert "nvd888" not in redacted
    assert "[REDACTED]" in redacted

    # Delivery, sync & bot logs persist redacted errors
    from app.services.dispatcher import _record_delivery_log

    _record_delivery_log(
        None,
        {"id": None, "name": "TestHook", "platform": "synology"},
        "Test Notice",
        "failed",
        raw_err,
    )
    record_sync_log(
        feed_id=1,
        feed_name="test",
        source_group="test",
        trigger_type="manual_single",
        status="error",
        error_message=raw_err,
    )
    record_bot_command_log(
        platform="telegram",
        channel_ref="1",
        sender="u",
        command="status",
        raw_text="/status",
        status="error",
        error_message=raw_err,
    )
    delivery_logs = client.get("/api/logs").json()
    sync_logs = client.get("/api/logs/sync").json()
    bot_logs = client.get("/api/logs/bot-commands").json()
    for log_list in (delivery_logs, sync_logs, bot_logs):
        msg = log_list[0]["error_message"]
        assert "SECRET_TOK" not in msg
        assert "super-secret-hook" not in msg
        assert "syno999" not in msg
        assert "nvd888" not in msg
        assert "[REDACTED]" in msg

    # CSV formula injection escaping
    for prefix in ("=CMD()", "+1+1", "-2+3", "@SUM(A1)", "\t=1", "\r=1", " =CMD()"):
        assert sanitize_csv_cell(prefix).startswith("'")

    # Asset CSV export escapes formula payloads
    a_res = client.post(
        "/api/assets",
        json={"tag": "=1+1", "description": "+CMD()", "rpm_text": "openssl-3.0.7-1.el9.x86_64"},
    )
    assert a_res.status_code == 201
    aid = a_res.json()["id"]

    csv_all = client.get("/api/assets/export/all?format=csv").text
    assert "'=1+1" in csv_all
    assert "'+CMD()" in csv_all

    csv_single = client.get(f"/api/assets/{aid}/export?format=csv").text
    assert "'=1+1" in csv_single

    # Audit log CSV export escapes formula values
    client.post("/api/assets", json={"tag": "@SUM(1,2)", "rpm_text": ""})
    audit_csv = client.get("/api/logs/export?category=audit&format=csv").text
    assert "'@SUM(1,2)" in audit_csv


@pytest.mark.asyncio
async def test_upload_413_rpm_cap_webhook_malformed_json_ratelimit_and_sentinel_logs(client, isolated_db, monkeypatch):
    # 1. Chunked upload size limit raises 413
    from starlette.datastructures import UploadFile as StarletteUploadFile
    import io

    big_upload = StarletteUploadFile(filename="big.bin", file=io.BytesIO(b"X" * 2048))
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        await read_upload_with_limit(big_upload, max_bytes=1024, chunk_size=512)
    assert exc_info.value.status_code == 413

    # Verify DB import endpoint uses 413 when limit exceeded (patch router helper limit via monkeypatch)
    from app.routers import settings as settings_router

    async def fake_limit_413(file, max_bytes, chunk_size=65536):
        raise HTTPException(status_code=413, detail="too large")

    monkeypatch.setattr(settings_router, "read_upload_with_limit", fake_limit_413)
    imp_413 = client.post(
        "/api/settings/db/import",
        files={"file": ("huge.db", b"SQLite format 3\x00", "application/octet-stream")},
    )
    assert imp_413.status_code == 413

    # 2. rpm_text > 2_000_000 chars rejected with 422
    too_long_rpm = "a" * 2_000_001
    assert client.post("/api/assets", json={"tag": "huge-rpm", "rpm_text": too_long_rpm}).status_code == 422

    # 3. /api/webhooks/synology malformed JSON 400 + rate limit 429
    bad_json = client.post(
        "/api/webhooks/synology",
        content=b"{malformed-json",
        headers={"Content-Type": "application/json"},
    )
    assert bad_json.status_code == 400

    non_dict_json = client.post(
        "/api/webhooks/synology",
        content=b"[1, 2, 3]",
        headers={"Content-Type": "application/json"},
    )
    assert non_dict_json.status_code == 400

    # Exhaust remaining 18 failed attempts (2 already recorded above out of 20)
    for _ in range(18):
        r = client.post(
            "/api/webhooks/synology",
            content=b"{bad",
            headers={"Content-Type": "application/json"},
        )
        assert r.status_code == 400

    wh_limited = client.post(
        "/api/webhooks/synology",
        content=b"{bad",
        headers={"Content-Type": "application/json"},
    )
    assert wh_limited.status_code == 429
    assert int(wh_limited.headers.get("retry-after", "0")) >= 1

    # 4. Sentinel logs on DELETE /api/logs/auth and DELETE /api/logs/audit
    isolated_db.set_setting("auth_enabled", "true")
    assert client.post("/api/auth/setup", json={"username": "auditor", "password": "AuditorPassword1!"}).status_code == 200
    assert client.delete("/api/logs/auth").status_code == 200

    auth_logs_after = client.get("/api/logs/auth").json()
    assert len(auth_logs_after) == 1
    assert auth_logs_after[0]["event_type"] == "logs_clear"

    assert client.delete("/api/logs/audit").status_code == 200
    audit_logs_after = client.get("/api/logs/audit").json()
    assert len(audit_logs_after) == 1
    assert audit_logs_after[0]["action"] == "logs.clear"
    assert audit_logs_after[0]["details"].get("sentinel") is True


# =====================================================================
# Gate 2 Empirical Regression Tests (Reproducible Defenses / Edge Cases)
# =====================================================================


def test_ssrf_blocks_alternate_ipv4_notations(client, isolated_db, monkeypatch):
    # Ensure static IP parsing catches integer/hex/octal/shorthand IPv4 even if DNS fails
    def fail_getaddrinfo(*args, **kwargs):
        raise socket.gaierror("DNS unavailable")

    monkeypatch.setattr(socket, "getaddrinfo", fail_getaddrinfo)

    for url in (
        "http://2852039166/latest/meta-data/",      # decimal 169.254.169.254
        "http://0xa9fea9fe/latest/meta-data/",      # hex 169.254.169.254
        "http://0251.0376.0251.0376/latest/meta-data/",  # octal 169.254.169.254
        "http://169.254.43518/latest/meta-data/",   # shorthand 169.254.169.254
        "http://2130706433/",                       # decimal 127.0.0.1
        "http://0x7f.0.0.1/",                       # hex-dotted 127.0.0.1
        "http://0x7f000001/",                       # hex 127.0.0.1
        "http://0177.0.0.1/",                       # octal 127.0.0.1
        "http://127.1/",                            # shorthand 127.0.0.1
        "http://0/",                                # shorthand 0.0.0.0
    ):
        with pytest.raises(OutboundPolicyError):
            validate_outbound_url(url, allow_dns_failure=True)

    r_feed = client.post(
        "/api/feeds",
        json={"name": "DecimalSSRF", "source_group": "test", "url": "http://2852039166/rss.xml"},
    )
    assert r_feed.status_code == 400

    r_ch = client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "DecimalHook",
            "enabled": True,
            "config": {"webhook_url": "http://2130706433/hook"},
        },
    )
    assert r_ch.status_code == 400


@pytest.mark.asyncio
async def test_safe_async_request_handles_gzip_and_strips_cross_origin_auth_headers(isolated_db, monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    # 1. Content-Encoding: gzip streaming response must not crash with double-decompression DecodingError
    gz_body = gzip.compress(json.dumps({"ok": True, "source": "nvd"}).encode("utf-8"))

    def gz_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Encoding": "gzip", "Content-Type": "application/json"},
            content=gz_body,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(gz_handler)) as cli:
        resp = await safe_async_request("GET", "https://public.example.com/gz.json", client=cli)
        assert resp.status_code == 200
        assert resp.json() == {"ok": True, "source": "nvd"}

    # 2. Cross-origin 302 redirect must strip sensitive auth headers (apiKey, Authorization, Cookie)
    redirected_headers: dict[str, str] = {}

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.nvd.example.com":
            return httpx.Response(302, headers={"Location": "https://cdn.other.example.com/data"})
        redirected_headers.update({k.lower(): v for k, v in request.headers.items()})
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(redirect_handler)) as cli:
        resp2 = await safe_async_request(
            "GET",
            "https://api.nvd.example.com/cves",
            client=cli,
            headers={"apiKey": "SECRET-NVD-KEY", "Authorization": "Bearer SECRET", "Cookie": "sid=1"},
        )
        assert resp2.status_code == 200
        assert "apikey" not in redirected_headers
        assert "authorization" not in redirected_headers
        assert "cookie" not in redirected_headers


def test_settings_validates_ollama_url_when_toggling_enabled_or_clearing_allowlist(client):
    # Toggling ollama_enabled=True without re-sending ollama_base_url (default localhost) must validate outbound policy
    res_toggle = client.put("/api/settings", json={"ollama_enabled": True})
    assert res_toggle.status_code == 400

    # Enabling with explicit allowlist succeeds, then clearing allowlist while Ollama still points to 127.0.0.1 must fail
    res_ok = client.put(
        "/api/settings",
        json={
            "ollama_enabled": True,
            "ollama_base_url": "http://127.0.0.1:11434",
            "outbound_allowed_cidrs": "127.0.0.1/32",
        },
    )
    assert res_ok.status_code == 200

    res_clear = client.put("/api/settings", json={"outbound_allowed_cidrs": ""})
    assert res_clear.status_code == 400


def test_csv_formula_escaping_whitespace_and_newline_prefixes():
    for payload in (" \t=CMD()", "  \r+1", "\n=CMD()", "\n+1+1"):
        assert sanitize_csv_cell(payload).startswith("'"), f"Expected escaped formula for {payload!r}"
