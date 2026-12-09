from __future__ import annotations

import os
import secrets
from pathlib import Path


def _load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE lines from .env without overriding existing env vars."""
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


BASE_DIR = Path(__file__).resolve().parent.parent
_load_dotenv(BASE_DIR / ".env")


class Settings:
    def __init__(self) -> None:
        self.app_host: str = os.getenv("APP_HOST", "0.0.0.0")
        self.app_port: int = int(os.getenv("APP_PORT", "8000"))
        self.data_dir: Path = Path(os.getenv("DATA_DIR", str(BASE_DIR / "data"))).resolve()
        default_db = self.data_dir / "vulnwatch.db"
        self.db_path: Path = Path(os.getenv("DB_PATH", str(default_db))).resolve()

        self.auth_enabled: bool = os.getenv("AUTH_ENABLED", "true").lower() in {"1", "true", "yes", "on"}
        self.admin_username: str = os.getenv("ADMIN_USERNAME", "").strip()
        self.admin_password: str = os.getenv("ADMIN_PASSWORD", "").strip()
        self.session_secret_env: str = os.getenv("SESSION_SECRET", "").strip()

        self.poll_interval_minutes: int = max(1, int(os.getenv("POLL_INTERVAL_MINUTES", "15")))
        self.ollama_enabled: bool = os.getenv("OLLAMA_ENABLED", "false").lower() in {"1", "true", "yes", "on"}
        self.ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
        self.ollama_model: str = os.getenv("OLLAMA_MODEL", "llama3.2").strip()
        self.nvd_api_key: str = os.getenv("NVD_API_KEY", "").strip()

    def ensure_data_dir(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def get_session_secret(self) -> str:
        if self.session_secret_env:
            return self.session_secret_env
        self.ensure_data_dir()
        key_file = self.data_dir / ".secret_key"
        if key_file.is_file():
            key = key_file.read_text(encoding="utf-8").strip()
            if len(key) >= 32:
                return key
        key = secrets.token_hex(32)
        key_file.write_text(key, encoding="utf-8")
        return key


settings = Settings()
