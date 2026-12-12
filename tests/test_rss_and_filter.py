from __future__ import annotations

import pytest

from app.database import db
from app.services.filter_service import detect_urgent_keywords, should_notify_channel
from app.services.rss_fetcher import ingest_feed_entries, parse_rss_xml

SAMPLE_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>보호나라 보안공지</title>
    <item>
      <title>[긴급] OpenSSL 원격 코드 실행 취약점 보안 업데이트 권고 (CVE-2024-5535)</title>
      <link>https://knvd.krcert.or.kr/detailSecu.do?id=1001</link>
      <guid>knvd-1001</guid>
      <description><![CDATA[<p>OpenSSL 3.0.x 버전에서 원격 코드 실행(CVE-2024-5535) 취약점이 발견되었습니다.</p>]]></description>
      <pubDate>Wed, 02 Dec 2026 09:00:00 +0900</pubDate>
    </item>
    <item>
      <title>정기 시스템 점검 안내</title>
      <link>https://www.kisa.or.kr/notice/2001</link>
      <guid>kisa-2001</guid>
      <description>단순 시스템 점검 공지입니다.</description>
      <pubDate>Wed, 02 Dec 2026 08:00:00 +0900</pubDate>
    </item>
  </channel>
</rss>
"""


def test_parse_rss_xml_and_urgent_detection():
    entries = parse_rss_xml(SAMPLE_RSS)
    assert len(entries) == 2
    assert "OpenSSL" in entries[0]["title"]
    assert "<p>" not in entries[0]["raw_summary"]

    urgent, matched = detect_urgent_keywords(entries[0]["title"], entries[0]["raw_summary"], "긴급,RCE,원격 코드 실행,CVE")
    assert urgent is True
    assert "긴급" in matched
    assert "원격 코드 실행" in matched


@pytest.mark.asyncio
async def test_ingest_deduplication_and_initial_sync_skip(isolated_db, monkeypatch):
    dispatched: list[dict] = []

    async def fake_dispatch(article, **kwargs):
        dispatched.append(article)
        return [{"status": "sent"}]

    monkeypatch.setattr("app.services.dispatcher.dispatch_article", fake_dispatch)

    with db.connection() as conn:
        feed = dict(conn.execute("SELECT * FROM feeds LIMIT 1").fetchone())

    entries = parse_rss_xml(SAMPLE_RSS)
    # 1st ingest: initial sync -> stores 2 articles, skips notifications
    res1 = await ingest_feed_entries(feed, entries, notify=True)
    assert res1["new_articles"] == 2
    assert res1["initial_sync_skipped_notify"] is True
    assert len(dispatched) == 0

    # Refresh feed row (now initialized = 1)
    with db.connection() as conn:
        feed = dict(conn.execute("SELECT * FROM feeds WHERE id = ?", (feed["id"],)).fetchone())
        assert feed["initialized"] == 1

    # 2nd ingest with identical RSS -> 0 new articles (deduplicated)
    res2 = await ingest_feed_entries(feed, entries, notify=True)
    assert res2["new_articles"] == 0
    assert len(dispatched) == 0

    # 3rd ingest with 1 new article -> triggers notification
    db.set_setting("auto_cve_enrich", "false")
    new_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><item>
      <title>[긴급] Apache HTTP Server 취약점 (CVE-2026-12345)</title>
      <link>https://knvd.krcert.or.kr/detailSecu.do?id=9999</link>
      <guid>knvd-9999</guid>
      <description>Apache httpd 취약점 패치 권고</description>
    </item></channel></rss>"""
    res3 = await ingest_feed_entries(feed, parse_rss_xml(new_xml), notify=True)
    assert res3["new_articles"] == 1
    assert len(dispatched) == 1
    assert "CVE-2026-12345" in dispatched[0]["cve_ids"]


@pytest.mark.asyncio
async def test_rss_auto_cve_enrich_matches_assets_and_dispatches_bot(client, monkeypatch):
    # Register gpu1 (vulnerable 3.5.1) and gpu3 (patched 3.5.12)
    client.post("/api/assets", json={"tag": "gpu1", "rpm_text": "openssl-3.5.1-7.el9_7.x86_64"})
    client.post("/api/assets", json={"tag": "gpu3", "rpm_text": "openssl-3.5.12-1.el9_7.x86_64"})

    # Register an asset-impact-only Synology channel
    client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "자산영향 알림방",
            "enabled": True,
            "notify_asset_only": True,
            "config": {"webhook_url": "https://nas.local:5001/hook", "verify_ssl": False},
        },
    )

    # Mark feed #1 as already initialized so new entries trigger the full pipeline
    with db.connection() as conn:
        conn.execute("UPDATE feeds SET initialized = 1 WHERE id = 1")
        feed = dict(conn.execute("SELECT * FROM feeds WHERE id = 1").fetchone())

    # Mock NVD/CVE.org external lookup
    async def fake_fetch_cve(cve_id: str):
        return {
            "cve_id": cve_id,
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            "cwe_ids": "CWE-476",
            "description": "OpenSSL DANE TLS client crash.",
            "affected_products": [
                {
                    "vendor": "openssl",
                    "product": "openssl",
                    "version": "*",
                    "versionStartIncluding": "3.5.0",
                    "versionEndExcluding": "3.5.10",
                    "range_label": ">= 3.5.0 < 3.5.10",
                }
            ],
            "references": [],
            "source": "NVD API 2.0 + CVE.org",
            "published_at": "2026-11-18T12:17:00",
        }

    sent_messages: list[str] = []

    async def fake_send_synology(url: str, text: str, verify_ssl: bool = False, **kwargs):
        sent_messages.append(text)

    monkeypatch.setattr("app.services.cve_service.fetch_external_cve", fake_fetch_cve)
    monkeypatch.setattr("app.services.dispatcher.send_synology_webhook", fake_send_synology)

    rss_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><item>
      <title>OpenSSL 제품 보안 업데이트 권고 (CVE-2026-84786)</title>
      <link>https://knvd.krcert.or.kr/detail/84786</link>
      <guid>knvd-84786</guid>
      <description>OpenSSL 보안 업데이트가 공개되었습니다. CVE-2026-84786</description>
    </item></channel></rss>"""

    res = await ingest_feed_entries(feed, parse_rss_xml(rss_xml), notify=True)
    assert res["new_articles"] == 1
    assert res["enriched_cves"] == 1
    assert res["dispatched"] == 1
    assert len(sent_messages) == 1

    msg = sent_messages[0]
    assert "gpu1: openssl-3.5.1-7.el9_7.x86_64 사용중 (3.5.0 <= 3.5.1 < 3.5.10)" in msg
    assert "3.5.10 이상 업데이트 필요" in msg
    assert "gpu3" not in msg  # patched version must NOT trigger alert!
    assert "CVE-2026-84786 (CVSS 7.5 HIGH)" in msg


def test_channel_filtering_rules():
    article = {
        "feed_id": 1,
        "title": "Apache OpenSSL 긴급 취약점 (CVE-2026-0001)",
        "raw_summary": "원격 코드 실행 취약점",
        "cve_ids": "CVE-2026-0001",
        "is_urgent": True,
        "affected_assets": [{"tag": "v4.0.1-ccvm", "matches": []}],
    }
    ch_ok = {
        "enabled": True,
        "feed_ids": [1, 2],
        "asset_tags": ["v4.0.1-ccvm"],
        "notify_urgent_only": True,
        "notify_asset_only": True,
        "include_keywords": "OpenSSL, Nginx",
        "exclude_keywords": "입찰, 채용",
    }
    assert should_notify_channel(article, ch_ok)[0] is True

    ch_wrong_tag = {**ch_ok, "asset_tags": ["v4.0.2-scvm"]}
    assert should_notify_channel(article, ch_wrong_tag) == (False, "asset_tag_not_matched")

    ch_excluded = {**ch_ok, "exclude_keywords": "Apache"}
    assert should_notify_channel(article, ch_excluded)[0] is False


@pytest.mark.asyncio
async def test_non_asset_or_patched_articles_are_not_urgent_and_omit_urgent_header(client, monkeypatch):
    # Register general channel + urgent-only channel
    client.post(
        "/api/channels",
        json={
            "platform": "synology",
            "name": "전체 보안공지방",
            "enabled": True,
            "notify_urgent_only": False,
            "notify_asset_only": False,
            "config": {"webhook_url": "https://nas.local:5001/all", "verify_ssl": False},
        },
    )
    client.post(
        "/api/channels",
        json={
            "platform": "telegram",
            "name": "긴급 전용방",
            "enabled": True,
            "notify_urgent_only": True,
            "notify_asset_only": False,
            "config": {"bot_token": "123456:ABCDEF", "chat_id": "99999"},
        },
    )

    with db.connection() as conn:
        conn.execute("UPDATE feeds SET initialized = 1 WHERE id = 1")
        feed = dict(conn.execute("SELECT * FROM feeds WHERE id = 1").fetchone())

    syno_messages: list[str] = []
    tg_messages: list[str] = []

    async def fake_send_synology(url: str, text: str, verify_ssl: bool = False, **kwargs):
        syno_messages.append(text)

    async def fake_send_telegram(token: str, chat_id: str, html_msg: str, **kwargs):
        tg_messages.append(html_msg)

    async def fake_boho(*args, **kwargs):
        return []

    monkeypatch.setattr("app.services.dispatcher.send_synology_webhook", fake_send_synology)
    monkeypatch.setattr("app.services.dispatcher.send_telegram_message", fake_send_telegram)
    monkeypatch.setattr("app.services.cve_service.fetch_boho_affected_products", fake_boho)

    # 1. Zero active assets registered -> even CRITICAL CVSS + [긴급] title must NOT be urgent
    async def fake_fetch_cisco(cve_id: str):
        return {
            "cve_id": cve_id,
            "cvss_score": 9.8,
            "cvss_severity": "CRITICAL",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe_ids": "CWE-78",
            "description": "Cisco IOS XE RCE vulnerability.",
            "affected_products": [
                {
                    "vendor": "cisco",
                    "product": "ios_xe",
                    "version": "*",
                    "versionEndExcluding": "17.9.4",
                    "range_label": "< 17.9.4",
                }
            ],
            "references": [],
            "source": "NVD API 2.0",
            "published_at": "2026-12-12T00:00:00",
        }

    monkeypatch.setattr("app.services.cve_service.fetch_external_cve", fake_fetch_cisco)

    cisco_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><item>
      <title>[긴급] Cisco IOS XE 원격 코드 실행 취약점 보안 업데이트 권고 (CVE-2026-99001)</title>
      <link>https://knvd.krcert.or.kr/detail/99001</link>
      <guid>knvd-99001</guid>
      <description>원격 코드 실행 취약점 패치 권고 (CVE-2026-99001)</description>
    </item></channel></rss>"""

    res1 = await ingest_feed_entries(feed, parse_rss_xml(cisco_xml), notify=True)
    assert res1["new_articles"] == 1
    assert res1["dispatched"] == 1  # Only general Synology channel receives it; urgent-only Telegram is skipped
    assert len(tg_messages) == 0
    assert len(syno_messages) == 1
    assert syno_messages[0].startswith("🛡️ ")
    assert "🚨 [긴급]" not in syno_messages[0]

    # 2. Patched OpenSSL asset registered -> initial text match downgraded to non-urgent after CPE check
    client.post("/api/assets", json={"tag": "gpu3", "rpm_text": "openssl-3.5.12-1.el9_7.x86_64"})
    syno_messages.clear()

    async def fake_fetch_openssl(cve_id: str):
        return {
            "cve_id": cve_id,
            "cvss_score": 9.1,
            "cvss_severity": "CRITICAL",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "cwe_ids": "CWE-125",
            "description": "OpenSSL buffer over-read.",
            "affected_products": [
                {
                    "vendor": "openssl",
                    "product": "openssl",
                    "version": "*",
                    "versionStartIncluding": "3.5.0",
                    "versionEndExcluding": "3.5.10",
                    "range_label": ">= 3.5.0 < 3.5.10",
                }
            ],
            "references": [],
            "source": "NVD API 2.0",
            "published_at": "2026-12-12T01:00:00",
        }

    monkeypatch.setattr("app.services.cve_service.fetch_external_cve", fake_fetch_openssl)

    patched_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><item>
      <title>[긴급] OpenSSL 보안 업데이트 권고 (CVE-2026-99002)</title>
      <link>https://knvd.krcert.or.kr/detail/99002</link>
      <guid>knvd-99002</guid>
      <description>OpenSSL 원격 취약점 업데이트 권고 (CVE-2026-99002)</description>
    </item></channel></rss>"""

    res2 = await ingest_feed_entries(feed, parse_rss_xml(patched_xml), notify=True)
    assert res2["new_articles"] == 1
    assert len(tg_messages) == 0  # Still skipped by urgent-only channel!
    assert len(syno_messages) == 1
    assert syno_messages[0].startswith("🛡️ ")
    assert "🚨 [긴급]" not in syno_messages[0]

    items = client.get("/api/articles").json()["items"]
    assert all(it["is_urgent"] is False for it in items)
    assert client.get("/api/stats").json()["urgent_articles"] == 0


@pytest.mark.asyncio
async def test_asset_matched_urgency_requires_keyword_or_high_cvss(client, monkeypatch):
    client.post("/api/assets", json={"tag": "gpu1", "rpm_text": "openssl-3.5.1-7.el9_7.x86_64"})
    # Narrow urgent keywords so plain "보안 패치 안내" has no keyword match
    client.put("/api/settings", json={"urgent_keywords": "긴급,RCE"})

    with db.connection() as conn:
        conn.execute("UPDATE feeds SET initialized = 1 WHERE id = 1")
        feed = dict(conn.execute("SELECT * FROM feeds WHERE id = 1").fetchone())

    async def fake_boho(*args, **kwargs):
        return []

    monkeypatch.setattr("app.services.cve_service.fetch_boho_affected_products", fake_boho)

    # Case A: Asset impacted, but MEDIUM CVSS (5.3) and no urgent keyword -> NOT urgent
    async def fake_fetch_med(cve_id: str):
        return {
            "cve_id": cve_id,
            "cvss_score": 5.3,
            "cvss_severity": "MEDIUM",
            "cvss_vector": "",
            "cwe_ids": "",
            "description": "OpenSSL moderate issue.",
            "affected_products": [
                {
                    "vendor": "openssl",
                    "product": "openssl",
                    "version": "*",
                    "versionStartIncluding": "3.5.0",
                    "versionEndExcluding": "3.5.10",
                    "range_label": ">= 3.5.0 < 3.5.10",
                }
            ],
            "references": [],
            "source": "NVD API 2.0",
            "published_at": "2026-12-12T02:00:00",
        }

    monkeypatch.setattr("app.services.cve_service.fetch_external_cve", fake_fetch_med)
    med_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><item>
      <title>OpenSSL 보안 패치 안내 (CVE-2026-99003)</title>
      <link>https://knvd.krcert.or.kr/detail/99003</link>
      <guid>knvd-99003</guid>
      <description>OpenSSL 패치 안내입니다. CVE-2026-99003</description>
    </item></channel></rss>"""
    await ingest_feed_entries(feed, parse_rss_xml(med_xml), notify=True)

    # Case B: Asset impacted + HIGH CVSS (7.5), even without urgent keyword -> URGENT
    async def fake_fetch_high(cve_id: str):
        return {
            **(await fake_fetch_med(cve_id)),
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
        }

    monkeypatch.setattr("app.services.cve_service.fetch_external_cve", fake_fetch_high)
    high_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><item>
      <title>OpenSSL 보안 패치 안내 (CVE-2026-99004)</title>
      <link>https://knvd.krcert.or.kr/detail/99004</link>
      <guid>knvd-99004</guid>
      <description>OpenSSL 패치 안내입니다. CVE-2026-99004</description>
    </item></channel></rss>"""
    await ingest_feed_entries(feed, parse_rss_xml(high_xml), notify=True)

    by_cve = {it["cve_ids"]: it for it in client.get("/api/articles").json()["items"]}
    assert len(by_cve["CVE-2026-99003"]["affected_assets"]) == 1
    assert by_cve["CVE-2026-99003"]["is_urgent"] is False
    assert len(by_cve["CVE-2026-99004"]["affected_assets"]) == 1
    assert by_cve["CVE-2026-99004"]["is_urgent"] is True


@pytest.mark.asyncio
async def test_rescan_settings_toggle_and_legacy_db_migration_sync_urgency(client, monkeypatch):
    from app.services.command_handler import handle_bot_command

    with db.connection() as conn:
        conn.execute("UPDATE feeds SET initialized = 1 WHERE id = 1")
        feed = dict(conn.execute("SELECT * FROM feeds WHERE id = 1").fetchone())

    async def fake_boho(*args, **kwargs):
        return []

    async def fake_fetch_crit(cve_id: str):
        return {
            "cve_id": cve_id,
            "cvss_score": 9.8,
            "cvss_severity": "CRITICAL",
            "cvss_vector": "",
            "cwe_ids": "",
            "description": "OpenSSL critical RCE.",
            "affected_products": [
                {
                    "vendor": "openssl",
                    "product": "openssl",
                    "version": "*",
                    "versionStartIncluding": "3.5.0",
                    "versionEndExcluding": "3.5.10",
                    "range_label": ">= 3.5.0 < 3.5.10",
                }
            ],
            "references": [],
            "source": "NVD API 2.0",
            "published_at": "2026-12-12T03:00:00",
        }

    monkeypatch.setattr("app.services.cve_service.fetch_boho_affected_products", fake_boho)
    monkeypatch.setattr("app.services.cve_service.fetch_external_cve", fake_fetch_crit)

    xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><item>
      <title>[긴급] OpenSSL RCE 취약점 권고 (CVE-2026-99005)</title>
      <link>https://knvd.krcert.or.kr/detail/99005</link>
      <guid>knvd-99005</guid>
      <description>OpenSSL RCE CVE-2026-99005</description>
    </item></channel></rss>"""
    await ingest_feed_entries(feed, parse_rss_xml(xml), notify=True)

    # 1. No assets yet -> not urgent in stats, CVE list, or /urgent command
    assert client.get("/api/settings").json()["urgent_require_asset_match"] is True
    assert client.get("/api/stats").json()["urgent_articles"] == 0
    assert "현재 등록된 긴급 보안 공지가 없습니다" in (await handle_bot_command("/urgent", fmt="plain"))
    cves = client.get("/api/cve").json()
    assert cves[0]["cve_id"] == "CVE-2026-99005"
    assert cves[0]["is_urgent"] is False

    # 2. Add vulnerable asset -> rescan automatically promotes stored article to urgent!
    created = client.post("/api/assets", json={"tag": "gpu1", "rpm_text": "openssl-3.5.1-7.el9_7.x86_64"}).json()
    prof_id = created["id"]
    assert client.get("/api/stats").json()["urgent_articles"] == 1
    assert "CVE-2026-99005" in (await handle_bot_command("/urgent", fmt="plain"))
    assert client.get("/api/cve").json()[0]["is_urgent"] is True

    # 3. Upload patched rpm -qa -> rescan automatically demotes stored article back to non-urgent!
    client.post(f"/api/assets/{prof_id}/import-rpm", json={"rpm_text": "openssl-3.5.12-1.el9_7.x86_64"})
    assert client.get("/api/stats").json()["urgent_articles"] == 0
    assert client.get("/api/cve").json()[0]["is_urgent"] is False

    # 4. Toggle urgent_require_asset_match OFF in settings -> non-asset article becomes urgent immediately
    upd_off = client.put("/api/settings", json={"urgent_require_asset_match": False})
    assert upd_off.status_code == 200
    assert upd_off.json()["urgent_require_asset_match"] is False
    assert client.get("/api/stats").json()["urgent_articles"] == 1
    assert client.get("/api/cve").json()[0]["is_urgent"] is True

    # 5. Toggle urgent_require_asset_match back ON -> demoted immediately
    upd_on = client.put("/api/settings", json={"urgent_require_asset_match": True})
    assert upd_on.status_code == 200
    assert upd_on.json()["urgent_require_asset_match"] is True
    assert client.get("/api/stats").json()["urgent_articles"] == 0

    # 6. Simulate legacy DB before upgrade (missing urgent_require_asset_match + stale is_urgent=1)
    with db.connection() as conn:
        conn.execute("DELETE FROM app_settings WHERE key = 'urgent_require_asset_match'")
        conn.execute("UPDATE articles SET is_urgent = 1")
    db.init_db()
    assert db.get_setting("urgent_require_asset_match") == "true"
    assert client.get("/api/stats").json()["urgent_articles"] == 0
