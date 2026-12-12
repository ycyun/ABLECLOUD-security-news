from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import settings
from app.security import SECRET_PREFIX, encrypt_secret, hash_password, sanitize_http_url

TRIAGE_VALID_STATUSES: tuple[str, ...] = (
    "open",
    "in_progress",
    "patched",
    "backported",
    "accepted_risk",
    "false_positive",
)
TRIAGE_UNRESOLVED_STATUSES: frozenset[str] = frozenset({"open", "in_progress"})
TRIAGE_RESOLVED_STATUSES: frozenset[str] = frozenset(
    {"patched", "backported", "accepted_risk", "false_positive"}
)

DEFAULT_FEEDS: list[dict[str, Any]] = [
    {
        "name": "보호나라 보안공지",
        "source_group": "보호나라",
        "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133",
        "enabled": 1,
    },
    {
        "name": "보호나라 취약점 정보",
        "source_group": "보호나라",
        "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000302",
        "enabled": 1,
    },
    {
        "name": "보호나라 보고서/가이드",
        "source_group": "보호나라",
        "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000127",
        "enabled": 1,
    },
    {
        "name": "보호나라 공지사항",
        "source_group": "보호나라",
        "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000132",
        "enabled": 0,
    },
    {
        "name": "보호나라 사이버위협 경보단계",
        "source_group": "보호나라",
        "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000342",
        "enabled": 1,
    },
    {
        "name": "KNVD 보안공지",
        "source_group": "KNVD",
        "url": "https://knvd.krcert.or.kr/rss/security/notice",
        "enabled": 1,
    },
    {
        "name": "KNVD 공개된 취약점",
        "source_group": "KNVD",
        "url": "https://knvd.krcert.or.kr/rss/security/info",
        "enabled": 1,
    },
    {
        "name": "KISA 공지사항",
        "source_group": "KISA",
        "url": "https://www.kisa.or.kr/rss/401",
        "enabled": 1,
    },
    {
        "name": "KISA 보도자료",
        "source_group": "KISA",
        "url": "https://www.kisa.or.kr/rss/402",
        "enabled": 0,
    },
]

DEFAULT_URGENT_KEYWORDS = "긴급,심각,원격 코드 실행,RCE,제로데이,0-day,치명적,CVE,권고,침해,권한 상승,임의 코드 실행"

DEFAULT_BRAND_NAME = "VulnWatch"
DEFAULT_BRAND_SUBTITLE = "KISA · 보호나라 · CVE"
DEFAULT_BRAND_LOGIN_SUBTITLE = "보호나라 · KNVD · KISA 보안 취약점 관제 & 알림 봇"
DEFAULT_BRAND_ICON = "🛡️"

DEFAULT_OLLAMA_PROMPT = (
    "당신은 한국어 사이버 보안 분석가입니다. 아래 보안 취약점 공지를 실무자가 즉시 파악할 수 있도록 "
    "정확히 3줄의 불릿(-)으로 요약하세요.\n"
    "- 1줄: 영향 대상 제품/OS/버전\n"
    "- 2줄: 취약점 핵심 원인 및 위험도\n"
    "- 3줄: 권장 조치 사항(패치/업데이트/완화방안)\n"
    "불필요한 인사말 없이 3줄만 간결하게 작성하세요."
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Database:
    def __init__(self, db_path: Path | None = None) -> None:
        self._db_path = db_path or settings.db_path
        self._lock = threading.RLock()
        self._cve_cache_version: int = 0
        self._cache_lock = threading.Lock()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def get_cve_cache_version(self) -> int:
        with self._cache_lock:
            return self._cve_cache_version

    def bump_cve_cache_version(self) -> int:
        with self._cache_lock:
            self._cve_cache_version += 1
            return self._cve_cache_version

    def configure(self, db_path: Path) -> None:
        self._db_path = Path(db_path).resolve()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()
        self.bump_cve_cache_version()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            conn = sqlite3.connect(str(self._db_path), timeout=30, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_db(self) -> None:
        with self.connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS feeds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    source_group TEXT NOT NULL DEFAULT '사용자 정의',
                    url TEXT NOT NULL UNIQUE,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    initialized INTEGER NOT NULL DEFAULT 0,
                    last_fetched_at TEXT,
                    last_status TEXT DEFAULT 'pending',
                    last_error TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS articles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    feed_id INTEGER NOT NULL,
                    guid_hash TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    link TEXT NOT NULL,
                    raw_summary TEXT DEFAULT '',
                    ai_summary TEXT DEFAULT '',
                    published_at TEXT NOT NULL,
                    fetched_at TEXT NOT NULL,
                    is_urgent INTEGER NOT NULL DEFAULT 0,
                    matched_keywords TEXT DEFAULT '',
                    cve_ids TEXT DEFAULT '',
                    affected_assets_json TEXT DEFAULT '[]',
                    FOREIGN KEY (feed_id) REFERENCES feeds(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published_at DESC);
                CREATE INDEX IF NOT EXISTS idx_articles_feed ON articles(feed_id);
                CREATE INDEX IF NOT EXISTS idx_articles_urgent ON articles(is_urgent);

                CREATE TABLE IF NOT EXISTS asset_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tag TEXT NOT NULL UNIQUE,
                    description TEXT DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    package_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS asset_packages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    profile_id INTEGER NOT NULL,
                    raw_line TEXT NOT NULL,
                    package_name TEXT NOT NULL,
                    normalized_product TEXT NOT NULL,
                    version TEXT DEFAULT '',
                    release TEXT DEFAULT '',
                    arch TEXT DEFAULT '',
                    FOREIGN KEY (profile_id) REFERENCES asset_profiles(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_asset_packages_profile ON asset_packages(profile_id);
                CREATE INDEX IF NOT EXISTS idx_asset_packages_product ON asset_packages(normalized_product);

                CREATE TABLE IF NOT EXISTS cve_cache (
                    cve_id TEXT PRIMARY KEY,
                    cvss_score REAL,
                    cvss_severity TEXT DEFAULT 'UNKNOWN',
                    cvss_vector TEXT DEFAULT '',
                    cwe_ids TEXT DEFAULT '',
                    description TEXT DEFAULT '',
                    affected_products_json TEXT DEFAULT '[]',
                    references_json TEXT DEFAULT '[]',
                    ai_summary TEXT DEFAULT '',
                    source TEXT DEFAULT '',
                    published_at TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS channels (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    platform TEXT NOT NULL,
                    name TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    config_json TEXT NOT NULL DEFAULT '{}',
                    include_keywords TEXT DEFAULT '',
                    exclude_keywords TEXT DEFAULT '',
                    feed_ids_json TEXT DEFAULT '[]',
                    asset_tags_json TEXT DEFAULT '[]',
                    notify_urgent_only INTEGER NOT NULL DEFAULT 0,
                    notify_asset_only INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS delivery_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    article_id INTEGER,
                    channel_id INTEGER,
                    channel_name TEXT NOT NULL DEFAULT '',
                    platform TEXT NOT NULL DEFAULT '',
                    target_title TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    error_message TEXT DEFAULT '',
                    sent_at TEXT NOT NULL,
                    FOREIGN KEY (article_id) REFERENCES articles(id) ON DELETE SET NULL,
                    FOREIGN KEY (channel_id) REFERENCES channels(id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_delivery_logs_sent ON delivery_logs(sent_at DESC);

                CREATE TABLE IF NOT EXISTS sync_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trigger_type TEXT NOT NULL DEFAULT 'manual_single',
                    feed_id INTEGER,
                    feed_name TEXT NOT NULL DEFAULT '',
                    source_group TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'ok',
                    fetched_entries INTEGER NOT NULL DEFAULT 0,
                    new_articles INTEGER NOT NULL DEFAULT 0,
                    enriched_cves INTEGER NOT NULL DEFAULT 0,
                    dispatched INTEGER NOT NULL DEFAULT 0,
                    initial_sync_skipped INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    actor TEXT NOT NULL DEFAULT 'system',
                    error_message TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (feed_id) REFERENCES feeds(id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_sync_logs_created ON sync_logs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_sync_logs_status ON sync_logs(status);

                CREATE TABLE IF NOT EXISTS auth_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    username TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    client_ip TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    detail TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_auth_logs_created ON auth_logs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_auth_logs_status ON auth_logs(status);

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL DEFAULT 'anonymous',
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL DEFAULT '',
                    resource_id TEXT NOT NULL DEFAULT '',
                    resource_name TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'success',
                    client_ip TEXT NOT NULL DEFAULT '',
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
                CREATE INDEX IF NOT EXISTS idx_audit_logs_resource ON audit_logs(resource_type);

                CREATE TABLE IF NOT EXISTS bot_command_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    platform TEXT NOT NULL,
                    channel_ref TEXT NOT NULL DEFAULT '',
                    sender TEXT NOT NULL DEFAULT '',
                    command TEXT NOT NULL DEFAULT '',
                    raw_text TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'ok',
                    response_preview TEXT NOT NULL DEFAULT '',
                    client_ip TEXT NOT NULL DEFAULT '',
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    error_message TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_bot_cmd_logs_created ON bot_command_logs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_bot_cmd_logs_platform ON bot_command_logs(platform);

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    token_version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS bot_users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    platform TEXT NOT NULL,
                    channel_id INTEGER NOT NULL DEFAULT 0,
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
                    UNIQUE(platform, channel_id, user_id)
                );

                CREATE INDEX IF NOT EXISTS idx_bot_users_status ON bot_users(status);
                CREATE INDEX IF NOT EXISTS idx_bot_users_platform ON bot_users(platform);

                CREATE TABLE IF NOT EXISTS cve_asset_triage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cve_id TEXT NOT NULL,
                    asset_tag TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    note TEXT NOT NULL DEFAULT '',
                    updated_by TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL,
                    UNIQUE(cve_id, asset_tag)
                );
                CREATE INDEX IF NOT EXISTS idx_triage_cve ON cve_asset_triage(cve_id);
                CREATE INDEX IF NOT EXISTS idx_triage_tag ON cve_asset_triage(asset_tag);
                CREATE INDEX IF NOT EXISTS idx_triage_status ON cve_asset_triage(status);

                CREATE TABLE IF NOT EXISTS ai_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    base_url TEXT NOT NULL DEFAULT '',
                    api_key_enc TEXT NOT NULL DEFAULT '',
                    model TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    priority INTEGER NOT NULL DEFAULT 100,
                    last_status TEXT NOT NULL DEFAULT 'idle',
                    last_error TEXT NOT NULL DEFAULT '',
                    last_used_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ai_profiles_priority ON ai_profiles(priority ASC, id ASC);
                """
            )

            user_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(users)").fetchall()
            }
            if "token_version" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1")

            bot_user_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(bot_users)").fetchall()
            }
            if bot_user_cols and "channel_id" not in bot_user_cols:
                conn.execute("DROP TABLE IF EXISTS bot_users_new")
                conn.execute(
                    """
                    CREATE TABLE bot_users_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        platform TEXT NOT NULL,
                        channel_id INTEGER NOT NULL DEFAULT 0,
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
                        UNIQUE(platform, channel_id, user_id)
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO bot_users_new (
                        id, platform, channel_id, user_id, username, display_name,
                        last_channel_ref, last_command, status, note, attempt_count,
                        requested_at, last_seen_at, decided_at, decided_by
                    )
                    SELECT
                        id, platform, 0, user_id, username, display_name,
                        last_channel_ref, last_command, status, note, attempt_count,
                        requested_at, last_seen_at, decided_at, decided_by
                    FROM bot_users
                    """
                )
                conn.execute("DROP TABLE bot_users")
                conn.execute("ALTER TABLE bot_users_new RENAME TO bot_users")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_bot_users_status ON bot_users(status)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_bot_users_platform ON bot_users(platform)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_bot_users_channel ON bot_users(channel_id)")

            now = utc_now_iso()
            # Seed default RSS feeds only if feeds table is empty
            existing_feeds = conn.execute("SELECT COUNT(*) AS cnt FROM feeds").fetchone()["cnt"]
            if existing_feeds == 0:
                for feed in DEFAULT_FEEDS:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO feeds (name, source_group, url, enabled, initialized, created_at)
                        VALUES (?, ?, ?, ?, 0, ?)
                        """,
                        (feed["name"], feed["source_group"], feed["url"], feed["enabled"], now),
                    )

            had_urgent_asset_setting = (
                conn.execute(
                    "SELECT 1 FROM app_settings WHERE key = 'urgent_require_asset_match'"
                ).fetchone()
                is not None
            )
            existing_articles_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM articles").fetchone()["cnt"]

            # Seed default settings
            defaults = {
                "poll_interval_minutes": str(settings.poll_interval_minutes),
                "urgent_keywords": DEFAULT_URGENT_KEYWORDS,
                "urgent_require_asset_match": "true",
                "auth_enabled": "true" if settings.auth_enabled else "false",
                "ollama_enabled": "true" if settings.ollama_enabled else "false",
                "ollama_base_url": settings.ollama_base_url,
                "ollama_model": settings.ollama_model,
                "ollama_auto_mode": "urgent",  # off | urgent | all
                "ollama_prompt": DEFAULT_OLLAMA_PROMPT,
                "ai_summary_enabled": "true",
                "ai_extract_cve_products": "true",
                "nvd_api_key": encrypt_secret(settings.nvd_api_key) if settings.nvd_api_key else "",
                "outbound_blocked_cidrs": settings.outbound_blocked_cidrs,
                "outbound_allowed_cidrs": settings.outbound_allowed_cidrs,
                "inbound_blocked_cidrs": settings.inbound_blocked_cidrs,
                "trusted_proxy_cidrs": settings.trusted_proxy_cidrs,
                "bot_whitelist_enabled": "true",
                "skip_initial_sync_notifications": "true",
                "auto_cve_enrich": "true",
                "auto_cve_max_per_article": "5",
                "public_base_url": settings.public_base_url,
                "log_retention_days_ops": "90",
                "log_retention_days_security": "365",
                "brand_name": DEFAULT_BRAND_NAME,
                "brand_subtitle": DEFAULT_BRAND_SUBTITLE,
                "brand_login_subtitle": DEFAULT_BRAND_LOGIN_SUBTITLE,
                "brand_icon": DEFAULT_BRAND_ICON,
                "brand_bot_name": "",
                "bot_message_templates": "{}",
                "channel_delivery_defaults": json.dumps(
                    {
                        "synology": {"send_interval_sec": 2.5, "retry_delay_sec": 3.0, "max_retries": 3},
                        "telegram": {"send_interval_sec": 0.5, "retry_delay_sec": 2.0, "max_retries": 2},
                        "discord": {"send_interval_sec": 1.0, "retry_delay_sec": 2.0, "max_retries": 2},
                    },
                    ensure_ascii=False,
                ),
            }
            for k, v in defaults.items():
                conn.execute(
                    "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)",
                    (k, v),
                )

            # One-time plaintext -> enc:v1: secret migration
            nvd_row = conn.execute("SELECT value FROM app_settings WHERE key = 'nvd_api_key'").fetchone()
            if nvd_row:
                nvd_val = nvd_row["value"] or ""
                if nvd_val and not nvd_val.startswith(SECRET_PREFIX):
                    conn.execute(
                        "UPDATE app_settings SET value = ? WHERE key = 'nvd_api_key'",
                        (encrypt_secret(nvd_val),),
                    )

            secret_cfg_keys = ("bot_token", "webhook_url", "outgoing_token")
            for ch_row in conn.execute("SELECT id, config_json FROM channels").fetchall():
                try:
                    cfg = json.loads(ch_row["config_json"] or "{}")
                except Exception:
                    continue
                if not isinstance(cfg, dict):
                    continue
                changed = False
                for sk in secret_cfg_keys:
                    sv = cfg.get(sk)
                    if isinstance(sv, str) and sv and not sv.startswith(SECRET_PREFIX):
                        cfg[sk] = encrypt_secret(sv)
                        changed = True
                if changed:
                    conn.execute(
                        "UPDATE channels SET config_json = ? WHERE id = ?",
                        (json.dumps(cfg, ensure_ascii=False), ch_row["id"]),
                    )

            # Ensure any unencrypted ai_profiles api_key_enc is encrypted, and migrate active legacy Ollama config
            for ai_row in conn.execute("SELECT id, api_key_enc FROM ai_profiles").fetchall():
                ak = ai_row["api_key_enc"] or ""
                if ak and not ak.startswith(SECRET_PREFIX):
                    conn.execute(
                        "UPDATE ai_profiles SET api_key_enc = ? WHERE id = ?",
                        (encrypt_secret(ak), ai_row["id"]),
                    )

            ai_profile_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM ai_profiles").fetchone()["cnt"]
            legacy_ollama_on = (
                conn.execute("SELECT value FROM app_settings WHERE key = 'ollama_enabled'").fetchone()
            )
            if ai_profile_cnt == 0 and legacy_ollama_on and (legacy_ollama_on["value"] or "").lower() == "true":
                ol_url_row = conn.execute("SELECT value FROM app_settings WHERE key = 'ollama_base_url'").fetchone()
                ol_mod_row = conn.execute("SELECT value FROM app_settings WHERE key = 'ollama_model'").fetchone()
                ol_url = ((ol_url_row["value"] if ol_url_row else "") or settings.ollama_base_url).strip().rstrip("/")
                ol_mod = ((ol_mod_row["value"] if ol_mod_row else "") or settings.ollama_model or "llama3.2").strip()
                conn.execute(
                    """
                    INSERT INTO ai_profiles (
                        name, provider, base_url, api_key_enc, model, enabled, priority,
                        last_status, last_error, last_used_at, created_at, updated_at
                    ) VALUES (?, 'ollama', ?, '', ?, 1, 1, 'idle', '', '', ?, ?)
                    """,
                    ("기본 Ollama", ol_url, ol_mod, now, now),
                )

            # Seed admin account from env if configured and no user exists yet
            if settings.admin_username and settings.admin_password:
                user_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
                if user_cnt == 0:
                    pw_hash, salt = hash_password(settings.admin_password)
                    conn.execute(
                        "INSERT INTO users (username, password_hash, salt, token_version, created_at) VALUES (?, ?, ?, 1, ?)",
                        (settings.admin_username, pw_hash, salt, now),
                    )
        if not had_urgent_asset_setting and existing_articles_cnt > 0:
            from app.services.asset_matcher import rescan_all_articles

            rescan_all_articles()
        self.bump_cve_cache_version()

    # ---------- Settings helpers ----------
    def get_setting(self, key: str, default: str = "") -> str:
        with self.connection() as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def get_all_settings(self) -> dict[str, str]:
        with self.connection() as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
            return {r["key"]: r["value"] for r in rows}

    def set_setting(self, key: str, value: str) -> None:
        with self.connection() as conn:
            conn.execute(
                "INSERT INTO app_settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )

    def set_settings(self, items: dict[str, str]) -> None:
        with self.connection() as conn:
            for k, v in items.items():
                conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (k, str(v)),
                )

    def get_public_base_url(self) -> str:
        raw = self.get_setting("public_base_url", settings.public_base_url)
        return sanitize_http_url(raw).rstrip("/")

    def get_branding(self) -> dict[str, str]:
        raw = self.get_all_settings()
        brand_name = (raw.get("brand_name") or "").strip() or DEFAULT_BRAND_NAME
        brand_subtitle = (
            raw["brand_subtitle"].strip()
            if "brand_subtitle" in raw
            else DEFAULT_BRAND_SUBTITLE
        )
        brand_login_subtitle = (
            raw["brand_login_subtitle"].strip()
            if "brand_login_subtitle" in raw
            else DEFAULT_BRAND_LOGIN_SUBTITLE
        )
        brand_icon = (raw.get("brand_icon") or "").strip() or DEFAULT_BRAND_ICON
        raw_bot_name = (raw.get("brand_bot_name") or "").strip()
        effective_bot_name = raw_bot_name or f"{brand_name} 보안봇"
        return {
            "brand_name": brand_name,
            "brand_subtitle": brand_subtitle,
            "brand_login_subtitle": brand_login_subtitle,
            "brand_icon": brand_icon,
            "brand_bot_name": raw_bot_name,
            "effective_bot_name": effective_bot_name,
        }

    def rename_asset_tag_references(
        self,
        conn: sqlite3.Connection,
        old_tag: str,
        new_tag: str,
        updated_at: str,
    ) -> dict[str, int]:
        if not old_tag or not new_tag or old_tag == new_tag:
            return {"channels_updated": 0, "triage_updated": 0}

        channels_updated = 0
        for ch_row in conn.execute("SELECT id, asset_tags_json FROM channels").fetchall():
            tags = self.parse_json_field(ch_row["asset_tags_json"], [])
            if not isinstance(tags, list) or old_tag not in tags:
                continue
            deduped: list[str] = []
            seen: set[str] = set()
            for item in tags:
                val = new_tag if item == old_tag else str(item)
                if val and val not in seen:
                    seen.add(val)
                    deduped.append(val)
            conn.execute(
                "UPDATE channels SET asset_tags_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(deduped, ensure_ascii=False), updated_at, ch_row["id"]),
            )
            channels_updated += 1

        triage_updated = 0
        triage_rows = conn.execute(
            "SELECT id, cve_id FROM cve_asset_triage WHERE asset_tag = ?",
            (old_tag,),
        ).fetchall()
        for row in triage_rows:
            existing = conn.execute(
                "SELECT id FROM cve_asset_triage WHERE cve_id = ? AND asset_tag = ?",
                (row["cve_id"], new_tag),
            ).fetchone()
            if existing:
                conn.execute("DELETE FROM cve_asset_triage WHERE id = ?", (row["id"],))
            else:
                conn.execute(
                    "UPDATE cve_asset_triage SET asset_tag = ? WHERE id = ?",
                    (new_tag, row["id"]),
                )
            triage_updated += 1

        if channels_updated or triage_updated:
            self.bump_cve_cache_version()

        return {"channels_updated": channels_updated, "triage_updated": triage_updated}

    # ---------- User helpers ----------
    def has_any_user(self) -> bool:
        with self.connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return bool(row and row["cnt"] > 0)

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return dict(row) if row else None

    def create_user(self, username: str, password: str) -> dict[str, Any]:
        pw_hash, salt = hash_password(password)
        now = utc_now_iso()
        with self.connection() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, salt, token_version, created_at) VALUES (?, ?, ?, 1, ?)",
                (username.strip(), pw_hash, salt, now),
            )
            row = conn.execute(
                "SELECT id, username, token_version, created_at FROM users WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return dict(row)

    def update_user_password(self, user_id: int, new_password: str) -> int:
        pw_hash, salt = hash_password(new_password)
        with self.connection() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, salt = ?, token_version = token_version + 1 WHERE id = ?",
                (pw_hash, salt, user_id),
            )
            row = conn.execute("SELECT token_version FROM users WHERE id = ?", (user_id,)).fetchone()
            return int(row["token_version"]) if row else 1

    def bump_user_token_version(self, user_id: int) -> int:
        with self.connection() as conn:
            conn.execute(
                "UPDATE users SET token_version = token_version + 1 WHERE id = ?",
                (user_id,),
            )
            row = conn.execute("SELECT token_version FROM users WHERE id = ?", (user_id,)).fetchone()
            return int(row["token_version"]) if row else 1

    def bump_all_users_token_version(self) -> None:
        with self.connection() as conn:
            conn.execute("UPDATE users SET token_version = token_version + 1")

    # ---------- Generic row helpers ----------
    @staticmethod
    def parse_json_field(raw: str | None, default: Any) -> Any:
        if not raw:
            return default
        try:
            return json.loads(raw)
        except Exception:
            return default


db = Database()
