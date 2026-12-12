from __future__ import annotations

from app.database import db


def test_full_auth_lifecycle_and_protection(client):
    # Enable auth
    db.set_setting("auth_enabled", "true")

    # Needs setup initially
    st = client.get("/api/auth/status").json()
    assert st["auth_enabled"] is True
    assert st["needs_setup"] is True
    assert st["authenticated"] is False

    # Protected endpoints return 401
    assert client.get("/api/feeds").status_code == 401
    assert client.get("/api/stats").status_code == 401
    # Health remains accessible
    assert client.get("/api/health").status_code == 200

    # Setup admin
    setup_res = client.post("/api/auth/setup", json={"username": "secadmin", "password": "StrongPassword123!"})
    assert setup_res.status_code == 200
    assert setup_res.json()["username"] == "secadmin"

    # Now authenticated via cookie
    assert client.get("/api/feeds").status_code == 200
    assert len(client.get("/api/feeds").json()) == 9  # 9 seeded default feeds

    # Logout clears cookie
    client.post("/api/auth/logout")
    assert client.get("/api/feeds").status_code == 401

    # Login with wrong password fails
    assert client.post("/api/auth/login", json={"username": "secadmin", "password": "wrong"}).status_code == 401

    # Login with right password succeeds
    assert client.post("/api/auth/login", json={"username": "secadmin", "password": "StrongPassword123!"}).status_code == 200
    assert client.get("/api/stats").status_code == 200

    # Change password
    cp = client.post(
        "/api/auth/change-password",
        json={"current_password": "StrongPassword123!", "new_password": "NewPassword456!"},
    )
    assert cp.status_code == 200

    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={"username": "secadmin", "password": "NewPassword456!"}).status_code == 200


def test_spa_deeplink_routes(client):
    for path in (
        "/",
        "/cve",
        "/cve/",
        "/cve/cve-2026-84786",
        "/assets",
        "/feeds",
        "/channels",
        "/channels/users",
        "/channels/delivery",
        "/logs",
        "/settings",
        "/admin",
        "/admin/policy",
        "/admin/security",
        "/admin/maintenance",
    ):
        resp = client.get(path)
        assert resp.status_code == 200
        assert "VulnWatch" in resp.text

    # Unknown /api/* paths must still return 404 JSON, not index.html
    assert client.get("/api/does-not-exist").status_code == 404
    assert client.get("/unknown-random-page").status_code == 404


def test_db_export_and_import_roundtrip(client):
    # Create an asset profile so we can verify full DB backup & restore
    r = client.post("/api/assets", json={"tag": "backup-node", "rpm_text": "openssl-3.5.1-7.el9_7.x86_64"})
    assert r.status_code == 201

    exp = client.get("/api/settings/db/export")
    assert exp.status_code == 200
    assert exp.content.startswith(b"SQLite format 3\x00")
    backup_db = exp.content

    # Reject non-SQLite file cleanly
    bad = client.post(
        "/api/settings/db/import",
        files={"file": ("notadb.db", b"this is not sqlite data" * 20, "application/octet-stream")},
    )
    assert bad.status_code == 400

    # Mutate live DB (delete asset)
    for prof in client.get("/api/assets").json():
        client.delete(f"/api/assets/{prof['id']}")
    assert client.get("/api/assets").json() == []

    # Restore backup DB
    imp = client.post(
        "/api/settings/db/import",
        files={"file": ("vulnwatch_backup.db", backup_db, "application/octet-stream")},
    )
    assert imp.status_code == 200
    assert imp.json()["summary"]["asset_profiles"] == 1

    restored_tags = [p["tag"] for p in client.get("/api/assets").json()]
    assert restored_tags == ["backup-node"]


def test_stats_tz_offset_and_local_datetime_format(client):
    from datetime import datetime, timezone
    from app.services.command_handler import _format_local_datetime

    # Insert an article published at current UTC time
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    with db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        conn.execute(
            """
            INSERT INTO articles (feed_id, guid_hash, title, link, raw_summary, published_at, fetched_at)
            VALUES (?, 'tz-test-guid', 'TZ Test Notice', 'https://example.com/tz', 'desc', ?, ?)
            """,
            (feed_id, now_iso, now_iso),
        )

    # KST (UTC+9 -> getTimezoneOffset() == -540) and UTC (0) both return valid stats including this article
    res_kst = client.get("/api/stats?tz_offset=-540")
    assert res_kst.status_code == 200
    assert res_kst.json()["today_articles"] >= 1

    res_utc = client.get("/api/stats?tz_offset=0")
    assert res_utc.status_code == 200
    assert res_utc.json()["today_articles"] >= 1

    # Invalid out-of-range offset is rejected cleanly
    assert client.get("/api/stats?tz_offset=9999").status_code == 422

    # Bot helper converts UTC ISO strings to non-empty local string without crashing
    formatted = _format_local_datetime("2026-12-11T01:24:33+00:00")
    assert formatted.startswith("2026-12-11") or formatted.startswith("2026-12-10")
    assert _format_local_datetime("없음") == "없음"
