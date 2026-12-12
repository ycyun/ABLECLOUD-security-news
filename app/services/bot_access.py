from __future__ import annotations

import threading
import time
from typing import Any

from app.database import db, utc_now_iso

VALID_PLATFORMS = {"telegram", "discord", "synology"}
VALID_STATUSES = {"pending", "approved", "blocked"}
PENDING_REPLY_COOLDOWN_SEC = 60.0

_PENDING_COOLDOWN_LOCK = threading.Lock()
_PENDING_LAST_REPLIED: dict[tuple[str, str], float] = {}


def reset_pending_cooldowns() -> None:
    """Clear the in-memory pending-reply cooldown map (primarily for tests)."""
    with _PENDING_COOLDOWN_LOCK:
        _PENDING_LAST_REPLIED.clear()


def _build_pending_notice(platform: str, user_id: str) -> str:
    """Return a polite approval-pending notice without leaking any asset, package, or CVE data."""
    return (
        "⏳ 봇 명령어 사용 승인 대기 중입니다.\n"
        f"• 플랫폼: {platform}\n"
        f"• 사용자 ID: {user_id}\n"
        "관리자가 VulnWatch 웹 대시보드(/channels)에서 해당 사용자 ID를 승인한 후 다시 시도해 주세요."
    )


def _is_whitelist_enabled() -> bool:
    raw = db.get_setting("bot_whitelist_enabled", "true").strip().lower()
    return raw not in {"false", "0", "off", "no"}


def _row_to_dict(row: Any) -> dict[str, Any]:
    return dict(row)


def check_or_register_bot_user(
    platform: str,
    user_id: str,
    *,
    username: str = "",
    display_name: str = "",
    channel_ref: str = "",
    command: str = "",
) -> tuple[bool, str, str | None]:
    """Check whether (platform, user_id) is approved, auto-registering unknown users as pending.

    Returns `(allowed, access_status, notice)`:
      - `allowed`: True only if whitelist is disabled or status == 'approved'
      - `access_status`: 'approved' | 'pending' | 'blocked' | 'rejected'
      - `notice`: polite pending notice (rate-limited to once per 60s), or None
    """
    if not _is_whitelist_enabled():
        return True, "approved", None

    plat = (platform or "").strip().lower()
    uid = str(user_id or "").strip()[:128]
    if plat not in VALID_PLATFORMS or not uid:
        return False, "rejected", None

    uname = (username or "").strip()[:120]
    dname = (display_name or "").strip()[:120]
    cref = (channel_ref or "").strip()[:120]
    cmd = (command or "").strip()[:40]
    now_iso = utc_now_iso()

    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM bot_users WHERE platform = ? AND user_id = ?",
            (plat, uid),
        ).fetchone()

        if row is not None:
            row_status = (row["status"] or "pending").strip().lower()
            merged_uname = uname or (row["username"] or "")
            merged_dname = dname or (row["display_name"] or "")

            if row_status == "approved":
                conn.execute(
                    """
                    UPDATE bot_users
                    SET username = ?, display_name = ?, last_channel_ref = ?,
                        last_command = ?, last_seen_at = ?
                    WHERE id = ?
                    """,
                    (merged_uname, merged_dname, cref, cmd, now_iso, row["id"]),
                )
                return True, "approved", None

            conn.execute(
                """
                UPDATE bot_users
                SET username = ?, display_name = ?, last_channel_ref = ?,
                    last_command = ?, attempt_count = attempt_count + 1, last_seen_at = ?
                WHERE id = ?
                """,
                (merged_uname, merged_dname, cref, cmd, now_iso, row["id"]),
            )
            if row_status == "blocked":
                return False, "blocked", None

            key = (plat, uid)
            now_mono = time.monotonic()
            with _PENDING_COOLDOWN_LOCK:
                last_ts = _PENDING_LAST_REPLIED.get(key)
                if last_ts is None or (now_mono - last_ts) >= PENDING_REPLY_COOLDOWN_SEC:
                    _PENDING_LAST_REPLIED[key] = now_mono
                    return False, "pending", _build_pending_notice(plat, uid)
            return False, "pending", None

        conn.execute(
            """
            INSERT INTO bot_users (
                platform, user_id, username, display_name, last_channel_ref,
                last_command, status, note, attempt_count, requested_at,
                last_seen_at, decided_at, decided_by
            ) VALUES (?, ?, ?, ?, ?, ?, 'pending', '', 1, ?, ?, '', '')
            """,
            (plat, uid, uname, dname, cref, cmd, now_iso, now_iso),
        )

    with _PENDING_COOLDOWN_LOCK:
        _PENDING_LAST_REPLIED[(plat, uid)] = time.monotonic()
    return False, "pending", _build_pending_notice(plat, uid)


def list_bot_users(status: str = "", platform: str = "") -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    st = (status or "").strip().lower()
    if st:
        clauses.append("status = ?")
        params.append(st)

    plat = (platform or "").strip().lower()
    if plat:
        clauses.append("platform = ?")
        params.append(plat)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = (
        f"SELECT * FROM bot_users {where_sql} "
        "ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, "
        "last_seen_at DESC, id DESC"
    )
    with db.connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_bot_user_counts() -> dict[str, int]:
    counts = {"pending": 0, "approved": 0, "blocked": 0, "total": 0}
    with db.connection() as conn:
        rows = conn.execute("SELECT status, COUNT(*) AS cnt FROM bot_users GROUP BY status").fetchall()
    for row in rows:
        st = (row["status"] or "").strip().lower()
        cnt = int(row["cnt"] or 0)
        if st in counts:
            counts[st] = cnt
        counts["total"] += cnt
    return counts


def get_pending_bot_users_count() -> int:
    with db.connection() as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM bot_users WHERE status = 'pending'").fetchone()
    return int(row["cnt"] or 0) if row else 0


def get_bot_user(bot_user_id: int) -> dict[str, Any] | None:
    with db.connection() as conn:
        row = conn.execute("SELECT * FROM bot_users WHERE id = ?", (bot_user_id,)).fetchone()
    return _row_to_dict(row) if row else None


def upsert_bot_user(
    platform: str,
    user_id: str,
    *,
    status: str = "approved",
    username: str = "",
    display_name: str = "",
    note: str = "",
    decided_by: str = "",
) -> dict[str, Any]:
    plat = (platform or "").strip().lower()
    if plat not in VALID_PLATFORMS:
        raise ValueError(f"지원하지 않는 플랫폼입니다: {platform}")
    uid = str(user_id or "").strip()
    if not uid or len(uid) > 128:
        raise ValueError("사용자 ID는 1~128자여야 합니다.")
    st = (status or "approved").strip().lower()
    if st not in VALID_STATUSES:
        raise ValueError(f"지원하지 않는 상태입니다: {status}")

    uname = (username or "").strip()[:120]
    dname = (display_name or "").strip()[:120]
    note_val = (note or "").strip()[:500]
    now_iso = utc_now_iso()
    decided_at = now_iso if st in {"approved", "blocked"} else ""
    decided_by_val = (decided_by or "").strip()[:80] if st in {"approved", "blocked"} else ""

    with db.connection() as conn:
        conn.execute(
            """
            INSERT INTO bot_users (
                platform, user_id, username, display_name, last_channel_ref,
                last_command, status, note, attempt_count, requested_at,
                last_seen_at, decided_at, decided_by
            ) VALUES (?, ?, ?, ?, '', '', ?, ?, 0, ?, ?, ?, ?)
            ON CONFLICT(platform, user_id) DO UPDATE SET
                status = excluded.status,
                username = CASE WHEN excluded.username != '' THEN excluded.username ELSE bot_users.username END,
                display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE bot_users.display_name END,
                note = CASE WHEN excluded.note != '' THEN excluded.note ELSE bot_users.note END,
                decided_at = excluded.decided_at,
                decided_by = excluded.decided_by
            """,
            (plat, uid, uname, dname, st, note_val, now_iso, now_iso, decided_at, decided_by_val),
        )
        row = conn.execute(
            "SELECT * FROM bot_users WHERE platform = ? AND user_id = ?",
            (plat, uid),
        ).fetchone()

    if st != "pending":
        with _PENDING_COOLDOWN_LOCK:
            _PENDING_LAST_REPLIED.pop((plat, uid), None)

    assert row is not None
    return _row_to_dict(row)


def update_bot_user(
    bot_user_id: int,
    *,
    status: str | None = None,
    note: str | None = None,
    decided_by: str = "",
) -> dict[str, Any] | None:
    with db.connection() as conn:
        existing = conn.execute("SELECT * FROM bot_users WHERE id = ?", (bot_user_id,)).fetchone()
        if existing is None:
            return None

        new_status = existing["status"]
        new_decided_at = existing["decided_at"]
        new_decided_by = existing["decided_by"]
        if status is not None:
            st = status.strip().lower()
            if st not in VALID_STATUSES:
                raise ValueError(f"지원하지 않는 상태입니다: {status}")
            new_status = st
            if st in {"approved", "blocked"}:
                new_decided_at = utc_now_iso()
                new_decided_by = (decided_by or "").strip()[:80]
            else:
                new_decided_at = ""
                new_decided_by = ""

        new_note = existing["note"] if note is None else note.strip()[:500]
        conn.execute(
            """
            UPDATE bot_users
            SET status = ?, note = ?, decided_at = ?, decided_by = ?
            WHERE id = ?
            """,
            (new_status, new_note, new_decided_at, new_decided_by, bot_user_id),
        )
        updated = conn.execute("SELECT * FROM bot_users WHERE id = ?", (bot_user_id,)).fetchone()

    if status is not None and new_status != "pending":
        with _PENDING_COOLDOWN_LOCK:
            _PENDING_LAST_REPLIED.pop((existing["platform"], existing["user_id"]), None)

    return _row_to_dict(updated) if updated else None


def delete_bot_user(bot_user_id: int) -> bool:
    with db.connection() as conn:
        existing = conn.execute(
            "SELECT platform, user_id FROM bot_users WHERE id = ?",
            (bot_user_id,),
        ).fetchone()
        if existing is None:
            return False
        conn.execute("DELETE FROM bot_users WHERE id = ?", (bot_user_id,))

    with _PENDING_COOLDOWN_LOCK:
        _PENDING_LAST_REPLIED.pop((existing["platform"], existing["user_id"]), None)
    return True
