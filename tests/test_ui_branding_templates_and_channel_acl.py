from __future__ import annotations

import base64
import json
import sqlite3
from pathlib import Path

import pytest

from app.database import Database
from app.services import dispatcher as disp_mod
from app.services.bot_access import reset_pending_cooldowns
from app.services.command_handler import handle_bot_command
from app.services.notifiers.discord_bot import build_discord_article_payload
from app.services.notifiers.synology import build_synology_article_text
from app.services.notifiers.telegram import build_telegram_article_html

# Minimal valid 1x1 transparent PNG bytes
VALID_1X1_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
)


@pytest.mark.asyncio
async def test_article_feed_deeplink_in_notifiers_commands_and_single_api(client, isolated_db):
    isolated_db.set_setting("public_base_url", "https://sec.example.com")

    with isolated_db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        cur = conn.execute(
            """
            INSERT INTO articles (
                feed_id, guid_hash, title, link, raw_summary, ai_summary,
                published_at, fetched_at, is_urgent, cve_ids, affected_assets_json
            ) VALUES (?, 'feed-link-guid-1', 'Apache HTTP Server 패치 권고', 'https://knvd.krcert.or.kr/n/1',
                      '원문 요약', '- 3줄 요약', '2026-12-12T09:00:00Z', '2026-12-12T09:05:00Z', 1,
                      'CVE-2026-1234', '[]')
            """,
            (feed_id,),
        )
        art_id = int(cur.lastrowid)

    # 1. Single article GET endpoint works for /?article=<id> deep-link focus
    single = client.get(f"/api/articles/{art_id}")
    assert single.status_code == 200
    art_obj = single.json()
    assert art_obj["id"] == art_id
    assert art_obj["title"] == "Apache HTTP Server 패치 권고"
    assert client.get("/api/articles/999999").status_code == 404

    # 2. All 3 notifier formats include BOTH the direct security feed link (/?article=<id>) and CVE link
    expected_feed_url = f"https://sec.example.com/?article={art_id}"
    expected_cve_url = "https://sec.example.com/cve/CVE-2026-1234"

    tg_html = build_telegram_article_html(art_obj)
    assert f'href="{expected_feed_url}"' in tg_html
    assert f'href="{expected_cve_url}"' in tg_html

    syno_txt = build_synology_article_text(art_obj)
    assert f"<{expected_feed_url}|" in syno_txt
    assert f"<{expected_cve_url}|" in syno_txt

    dc_payload = build_discord_article_payload(art_obj)
    dc_fields_blob = json.dumps(dc_payload["embeds"][0]["fields"], ensure_ascii=False)
    assert expected_feed_url in dc_fields_blob
    assert expected_cve_url in dc_fields_blob

    # 3. Interactive bot commands (/latest, /urgent, /search) also include the security feed link
    latest_tg = await handle_bot_command("/latest 3", fmt="telegram")
    assert expected_feed_url in latest_tg

    urgent_syno = await handle_bot_command("!urgent", fmt="synology")
    assert f"<{expected_feed_url}|보안피드>" in urgent_syno

    search_dc = await handle_bot_command("!search Apache", fmt="discord")
    assert f"[보안피드]({expected_feed_url})" in search_dc


@pytest.mark.asyncio
async def test_custom_branding_across_auth_settings_notifiers_and_commands(client, isolated_db):
    # Valid PNG data URI accepted; SVG or javascript rejected
    png_data_uri = f"data:image/png;base64,{base64.b64encode(VALID_1X1_PNG).decode('ascii')}"

    bad_svg = client.put(
        "/api/settings",
        json={"brand_icon": "data:image/svg+xml;base64,PHN2Zz48c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+PC9zdmc+"},
    )
    assert bad_svg.status_code == 400

    bad_html_icon = client.put("/api/settings", json={"brand_icon": "<script>x</script>"})
    assert bad_html_icon.status_code == 400

    upd = client.put(
        "/api/settings",
        json={
            "brand_name": "ABLECLOUD 보안관제",
            "brand_subtitle": "클라우드 취약점 모니터링",
            "brand_login_subtitle": "ABLECLOUD 통합 보안 관제 포털",
            "brand_icon": png_data_uri,
            "brand_bot_name": "ABLE 보안알림봇",
            "public_base_url": "https://sec.ablecloud.io",
        },
    )
    assert upd.status_code == 200
    data = upd.json()
    assert data["brand_name"] == "ABLECLOUD 보안관제"
    assert data["effective_bot_name"] == "ABLE 보안알림봇"
    assert data["brand_icon"] == png_data_uri

    # Reflected in unauthenticated-safe /api/auth/status for login screen branding
    auth_st = client.get("/api/auth/status").json()
    assert auth_st["branding"]["brand_name"] == "ABLECLOUD 보안관제"
    assert auth_st["branding"]["brand_login_subtitle"] == "ABLECLOUD 통합 보안 관제 포털"
    assert auth_st["branding"]["brand_icon"] == png_data_uri

    # Reflected in bot commands (/help, /status) and notifier payloads
    help_txt = await handle_bot_command("/help", fmt="telegram")
    assert "ABLECLOUD 보안관제 보안 취약점 봇 명령어 안내" in help_txt

    status_txt = await handle_bot_command("!status", fmt="synology")
    assert "ABLECLOUD 보안관제 시스템 현황" in status_txt

    sample = {
        "id": 77,
        "title": "커널 취약점 공지",
        "source_group": "보호나라",
        "link": "https://knvd.krcert.or.kr/77",
        "published_at": "2026-12-12T10:00:00Z",
    }
    dc = build_discord_article_payload(sample)
    assert dc["username"] == "ABLE 보안알림봇"
    assert "ABLECLOUD 보안관제" in dc["embeds"][0]["footer"]["text"]

    tg = build_telegram_article_html(sample)
    assert "ABLECLOUD 보안관제 보안 피드에서 보기" in tg


@pytest.mark.asyncio
async def test_bot_message_templates_global_channel_override_and_xss_safety(client, isolated_db, monkeypatch):
    isolated_db.set_setting("public_base_url", "https://sec.example.com")

    # 1. Preview endpoint renders custom template safely across all 3 platforms
    prev = client.post(
        "/api/settings/templates/preview",
        json={
            "kind": "article",
            "template": "[{brand_name}] {urgent_prefix} {title}\n피드: {feed_link}\n원문: {original_link}",
        },
    )
    assert prev.status_code == 200
    prev_json = prev.json()
    assert "https://sec.example.com/?article=101" in prev_json["telegram_html"]
    assert "https://sec.example.com/?article=101" in prev_json["synology_text"]
    assert "https://sec.example.com/?article=101" in prev_json["discord_payload"]["embeds"][0]["description"]

    # 2. Save global article template & verify HTML escaping when article title contains <script>
    save_tpl = client.put(
        "/api/settings",
        json={
            "bot_message_templates": {
                "article": "🔔 [{source}] {title} <태그테스트>\n{summary_section}\n👉 {feed_link}",
            }
        },
    )
    assert save_tpl.status_code == 200

    with isolated_db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        cur = conn.execute(
            """
            INSERT INTO articles (
                feed_id, guid_hash, title, link, raw_summary, ai_summary,
                published_at, fetched_at, is_urgent
            ) VALUES (?, 'tpl-xss-guid', '<script>alert(''xss'')</script> 긴급 패치',
                      'https://www.kisa.or.kr/notice/55', '원문', '- 요약 <b>태그</b> 포함',
                      '2026-12-12T12:00:00Z', '2026-12-12T12:00:00Z', 1)
            """,
            (feed_id,),
        )
        art_id = int(cur.lastrowid)

    malicious_article = {
        "id": art_id,
        "source_group": "KISA",
        "title": "<script>alert('xss')</script> 긴급 패치",
        "link": "https://www.kisa.or.kr/notice/55",
        "ai_summary": "- 요약 <b>태그</b> 포함",
        "published_at": "2026-12-12T12:00:00Z",
        "is_urgent": True,
    }
    tg_global = build_telegram_article_html(malicious_article)
    assert "<script>" not in tg_global
    assert "&lt;script&gt;" in tg_global
    assert "&lt;태그테스트&gt;" in tg_global
    assert f'href="https://sec.example.com/?article={art_id}"' in tg_global

    # 3. Per-channel template override takes precedence over global template
    ch_res = client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "커스텀 템플릿 채널",
            "enabled": True,
            "config": {
                "webhook_url": "https://nas.local:5001/webapi/entry.cgi?token=t1",
                "verify_ssl": False,
                "custom_article_template": "채널전용::{title}::{feed_url}",
            },
        },
    )
    assert ch_res.status_code == 201
    ch_id = ch_res.json()["id"]
    assert ch_res.json()["custom_article_template"] == "채널전용::{title}::{feed_url}"

    sent_texts: list[str] = []

    async def fake_syno_send(url, text, verify_ssl=False, **kwargs):
        sent_texts.append(text)

    monkeypatch.setattr(disp_mod, "send_synology_webhook", fake_syno_send)
    live_ch = disp_mod.get_channel_by_id(ch_id)
    assert live_ch is not None
    send_res = await disp_mod.send_article_to_channel(malicious_article, live_ch)
    assert send_res["status"] == "sent"
    assert len(sent_texts) == 1
    assert sent_texts[0] == f"채널전용::<script>alert('xss')</script> 긴급 패치::https://sec.example.com/?article={art_id}"


def test_per_channel_whitelist_modes_and_channel_scoped_bot_users(client, isolated_db):
    reset_pending_cooldowns()
    # Global whitelist ON by default
    isolated_db.set_setting("bot_whitelist_enabled", "true")

    # Channel A: open to everyone (bot_whitelist_mode = "disabled")
    ch_open = client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "오픈 공지방",
            "enabled": True,
            "config": {
                "webhook_url": "https://nas.local:5001/webapi/entry.cgi?token=inA",
                "outgoing_token": "tok-open-room",
                "bot_whitelist_mode": "disabled",
            },
        },
    ).json()
    assert ch_open["bot_whitelist_mode"] == "disabled"
    assert ch_open["effective_bot_whitelist_enabled"] is False

    # Channel B & Channel C: strict whitelist (inherit=ON and explicit enabled=ON)
    ch_sec_b = client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "보안1팀 채널",
            "enabled": True,
            "config": {
                "webhook_url": "https://nas.local:5001/webapi/entry.cgi?token=inB",
                "outgoing_token": "tok-sec-b",
                "bot_whitelist_mode": "enabled",
            },
        },
    ).json()
    ch_sec_c = client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "보안2팀 채널",
            "enabled": True,
            "config": {
                "webhook_url": "https://nas.local:5001/webapi/entry.cgi?token=inC",
                "outgoing_token": "tok-sec-c",
                "bot_whitelist_mode": "inherit",
            },
        },
    ).json()

    # 1. Unknown user in Channel A (disabled) executes !status immediately without approval!
    r_open = client.post(
        "/api/webhooks/synology",
        data={"token": "tok-open-room", "text": "!status", "user_id": "u-guest", "user_name": "guest"},
    )
    assert r_open.status_code == 200
    assert "시스템 현황" in r_open.json()["text"]

    # 2. Same user in Channel B (enabled) is held as pending for Channel B specifically
    r_b_pending = client.post(
        "/api/webhooks/synology",
        data={"token": "tok-sec-b", "text": "!status", "user_id": "u-analyst", "user_name": "analyst"},
    )
    assert r_b_pending.status_code == 200
    assert "승인 대기 중" in r_b_pending.json()["text"]
    assert "보안1팀 채널" in r_b_pending.json()["text"]

    b_users = client.get(f"/api/bot-users?platform=synology&channel_id={ch_sec_b['id']}").json()["items"]
    assert len(b_users) == 1
    assert b_users[0]["channel_id"] == ch_sec_b["id"]
    assert b_users[0]["channel_name"] == "보안1팀 채널"

    # Approve user ONLY for Channel B
    approve_b = client.patch(f"/api/bot-users/{b_users[0]['id']}", json={"status": "approved"})
    assert approve_b.status_code == 200

    # User now succeeds in Channel B...
    r_b_ok = client.post(
        "/api/webhooks/synology",
        data={"token": "tok-sec-b", "text": "!status", "user_id": "u-analyst", "user_name": "analyst"},
    )
    assert "시스템 현황" in r_b_ok.json()["text"]

    # ...but is STILL pending in Channel C!
    r_c_pending = client.post(
        "/api/webhooks/synology",
        data={"token": "tok-sec-c", "text": "!status", "user_id": "u-analyst", "user_name": "analyst"},
    )
    assert "승인 대기 중" in r_c_pending.json()["text"]

    # 3. Even if global whitelist is turned OFF, Channel B (explicit enabled) still enforces whitelist
    isolated_db.set_setting("bot_whitelist_enabled", "false")
    r_b_still_protected = client.post(
        "/api/webhooks/synology",
        data={"token": "tok-sec-b", "text": "!status", "user_id": "u-stranger", "user_name": "stranger"},
    )
    assert "승인 대기 중" in r_b_still_protected.json()["text"]

    # 4. Promoting u-analyst to platform-wide (channel_id=0) merges cleanly and grants access to Channel C too
    isolated_db.set_setting("bot_whitelist_enabled", "true")
    promote = client.patch(
        f"/api/bot-users/{b_users[0]['id']}",
        json={"status": "approved", "channel_id": 0},
    )
    assert promote.status_code == 200
    assert promote.json()["channel_id"] == 0

    # Delete Channel C's pending record so platform-wide approval applies
    c_rows = client.get(f"/api/bot-users?platform=synology&channel_id={ch_sec_c['id']}").json()["items"]
    for row in c_rows:
        if row["channel_id"] == ch_sec_c["id"]:
            client.delete(f"/api/bot-users/{row['id']}")

    r_c_now_ok = client.post(
        "/api/webhooks/synology",
        data={"token": "tok-sec-c", "text": "!status", "user_id": "u-analyst", "user_name": "analyst"},
    )
    assert "시스템 현황" in r_c_now_ok.json()["text"]

    # 5. Quick PATCH /api/channels/{id}/bot-policy endpoint toggles policy cleanly
    pol_patch = client.patch(
        f"/api/channels/{ch_sec_c['id']}/bot-policy",
        json={"bot_whitelist_mode": "disabled"},
    )
    assert pol_patch.status_code == 200
    assert pol_patch.json()["effective_bot_whitelist_enabled"] is False


def test_legacy_bot_users_schema_migration_and_logs_pagination(client, tmp_path: Path):
    # 1. Verify legacy bot_users table (without channel_id, with UNIQUE(platform, user_id)) migrates cleanly
    legacy_db_file = tmp_path / "legacy_upgrade.db"
    raw_conn = sqlite3.connect(str(legacy_db_file))
    raw_conn.executescript(
        """
        CREATE TABLE bot_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            platform TEXT NOT NULL,
            user_id TEXT NOT NULL,
            username TEXT NOT NULL DEFAULT '',
            display_name TEXT NOT NULL DEFAULT '',
            last_channel_ref TEXT NOT NULL DEFAULT '',
            last_command TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',
            note TEXT NOT NULL DEFAULT '',
            attempt_count INTEGER NOT NULL DEFAULT 1,
            requested_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            decided_at TEXT NOT NULL DEFAULT '',
            decided_by TEXT NOT NULL DEFAULT '',
            UNIQUE(platform, user_id)
        );
        INSERT INTO bot_users (platform, user_id, username, status, requested_at, last_seen_at)
        VALUES ('telegram', '777000', 'legacy_admin', 'approved', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
        """
    )
    raw_conn.commit()
    raw_conn.close()

    upgraded_db = Database(legacy_db_file)
    upgraded_db.init_db()
    with upgraded_db.connection() as conn:
        rows = conn.execute("SELECT platform, channel_id, user_id, status FROM bot_users").fetchall()
        assert len(rows) == 1
        assert rows[0]["channel_id"] == 0
        assert rows[0]["user_id"] == "777000"
        assert rows[0]["status"] == "approved"
        # Verify same user_id can now also be inserted for channel_id=1 without old UNIQUE(platform, user_id) error
        conn.execute(
            """
            INSERT INTO bot_users (platform, channel_id, user_id, status, requested_at, last_seen_at)
            VALUES ('telegram', 1, '777000', 'pending', '2026-12-12T00:00:00Z', '2026-12-12T00:00:00Z')
            """
        )

    # 2. Verify Logs API pagination (offset + limit + X-Total-Count header)
    # Generate several audit log entries via settings updates
    for i in range(4):
        client.put("/api/settings", json={"poll_interval_minutes": 10 + i})

    page1 = client.get("/api/logs/audit?limit=2&offset=0")
    assert page1.status_code == 200
    total_count = int(page1.headers["X-Total-Count"])
    assert total_count >= 4
    assert len(page1.json()) == 2

    page2 = client.get("/api/logs/audit?limit=2&offset=2")
    assert page2.status_code == 200
    assert len(page2.json()) == 2
    assert page1.json()[0]["id"] != page2.json()[0]["id"]
