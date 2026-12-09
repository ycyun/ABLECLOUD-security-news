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
    for path in ("/", "/cve", "/cve/", "/cve/cve-2026-84786", "/assets", "/feeds", "/channels", "/logs", "/settings", "/admin"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert "VulnWatch" in resp.text

    # Unknown /api/* paths must still return 404 JSON, not index.html
    assert client.get("/api/does-not-exist").status_code == 404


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
