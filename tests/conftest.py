from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.database import db
from app.main import app
from app.routers.auth import reset_auth_rate_limits
from app.routers.webhooks import reset_webhook_rate_limit
from app.services.bot_access import reset_pending_cooldowns
from app.services.summarizer import reset_ai_profile_cooldowns


@pytest.fixture(autouse=True)
def _reset_in_memory_security_state():
    reset_auth_rate_limits()
    reset_webhook_rate_limit()
    reset_pending_cooldowns()
    reset_ai_profile_cooldowns()
    yield
    reset_auth_rate_limits()
    reset_webhook_rate_limit()
    reset_pending_cooldowns()
    reset_ai_profile_cooldowns()


@pytest.fixture()
def isolated_db(tmp_path: Path):
    """Configure an isolated SQLite DB and data_dir per test function."""
    orig_data_dir = settings.data_dir
    orig_db_path = settings.db_path
    orig_secret_env = settings.session_secret_env

    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    db_file = tmp_path / "test_vulnwatch.db"
    settings.data_dir = data_dir
    settings.db_path = db_file
    settings.session_secret_env = ""

    db.configure(db_file)
    # Disable auth by default for unit tests that don't specifically test auth
    db.set_setting("auth_enabled", "false")
    try:
        yield db
    finally:
        settings.data_dir = orig_data_dir
        settings.db_path = orig_db_path
        settings.session_secret_env = orig_secret_env


@pytest.fixture()
def client(isolated_db):
    with TestClient(app, headers={"X-Requested-With": "VulnWatch"}) as c:
        yield c
