from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.database import db
from app.main import app


@pytest.fixture()
def isolated_db(tmp_path: Path):
    """Configure an isolated SQLite DB per test function."""
    db_file = tmp_path / "test_vulnwatch.db"
    db.configure(db_file)
    # Disable auth by default for unit tests that don't specifically test auth
    db.set_setting("auth_enabled", "false")
    yield db


@pytest.fixture()
def client(isolated_db):
    with TestClient(app) as c:
        yield c
