from __future__ import annotations

import threading
import time
from typing import Any

from app.database import db, utc_now_iso

VALID_PLATFORMS = {"telegram", "discord", "synology"}
VALID_STATUSES = {"pending", "approved", "blocked"}
VALID_WHITELIST_MODES = {"inherit", "enabled", "disabled"}
PENDING_REPLY_COOLDOWN_SEC = 60.0

_PENDING_COOLDOWN_LOCK = threading.Lock()
_PENDING_LAST_REPLIED: dict[tuple[str, int, str], float] = {}


def reset_pending_cooldowns() -> None:
    """Clear the in-memory pending-reply cooldown map (primarily for tests)."""
    with _PENDING_COOLDOWN_LOCK:
        _PENDING_LAST_REPLIED.clear()


def normalize_whitelist_mode(raw: Any) -> str:
    """Normalize a channel bot_whitelist_mode setting to 'inherit' | 'enabled' | 'disabled'."""
    if raw is True:
        return "enabled"
    if raw is False:
        return "disabled"
    val = str(raw or "").strip().lower()
    if val in {"enabled", "on", "true", "1"}:
        return "enabled"
    if val in {"disabled", "off", "false", "0"}:
        return "disabled"
    return "inherit"


def _is_whitelist_enabled() -> bool:
    raw = db.get_setting("bot_whitelist_enabled", "true").strip().lower()
    return raw not in {"false", "0", "off", "no"}


def resolve_channel_whitelist_policy(
    channel_id: int = 0,
    *,
    global_enabled: bool | None = None,
) -> dict[str, Any]:
    """Resolve effective bot command whitelist enforcement for a channel (or global when channel_id=0)."""
    g_enabled = _is_whitelist_enabled() if global_enabled is None else bool(global_enabled)
    cid = max(0, int(channel_id or 0))
    if cid <= 0:
        return {"mode": "inherit", "effective_enabled": g_enabled, "channel_name": "", "platform": ""}

    with db.connection() as conn:
        row = conn.execute(
            "SELECT id, platform, name, config_json FROM channels WHERE id = ?",
            (cid,),
        ).fetchone()
    if row is None:
        return {"mode": "inherit", "effective_enabled": g_enabled, "channel_name": "", "platform": ""}

    cfg = db.parse_json_field(row["config_json"], {})
    mode = normalize_whitelist_mode(cfg.get("bot_whitelist_mode") if isinstance(cfg, dict) else "inherit")
    if mode == "enabled":
        effective = True
    elif mode == "disabled":
        effective = False
    else:
        effective = g_enabled
    return {
        "mode": mode,
        "effective_enabled": effective,
        "channel_name": row["name"] or "",
        "platform": row["platform"] or "",
    }


def _build_pending_notice(platform: str, user_id: str, channel_name: str = "") -> str:
    """Return a polite approval-pending notice without leaking any asset, package, or CVE data."""
    brand_name = db.get_branding()["brand_name"]
    lines = [
        "⏳ 봇 명령어 사용 승인 대기 중입니다.",
        f"• 플랫폼: {platform}",
    ]
    if channel_name:
        lines.append(f"• 채널: {channel_name}")
    lines.append(f"• 사용자 ID: {user_id}")
    lines.append(
        f"관리자가 {brand_name} 웹 대시보드(/channels/users)에서 해당 사용자 ID를 승인한 후 다시 시도해 주세요."
    )
    return "\n".join(lines)


def _row_to_dict(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["channel_id"] = int(d.get("channel_id") or 0)
    if "channel_name" not in d or d["channel_name"] is None:
        d["channel_name"] = ""
    return d


def _emit_pending_notice_with_cooldown(plat: str, cid: int, uid: str, channel_name: str = "") -> str | None:
    key = (plat, cid, uid)
    now_mono = time.monotonic()
    with _PENDING_COOLDOWN_LOCK:
        last_ts = _PENDING_LAST_REPLIED.get(key)
        if last_ts is None or (now_mono - last_ts) >= PENDING_REPLY_COOLDOWN_SEC:
            _PENDING_LAST_REPLIED[key] = now_mono
            return _build_pending_notice(plat, uid, channel_name=channel_name)
    return None


def _clear_pending_cooldown(plat: str, uid: str, cid: int | None = None) -> None:
    with _PENDING_COOLDOWN_LOCK:
        if cid is None:
            for k in [k for k in _PENDING_LAST_REPLIED if k[0] == plat and k[2] == uid]:
                _PENDING_LAST_REPLIED.pop(k, None)
        else:
            _PENDING_LAST_REPLIED.pop((plat, cid, uid), None)


def check_or_register_bot_user(
    platform: str,
    user_id: str,
    *,
    username: str = "",
    display_name: str = "",
    channel_ref: str = "",
    command: str = "",
    channel_id: int = 0,
) -> tuple[bool, str, str | None]:
    """Check whether (platform, channel_id, user_id) is approved, auto-registering unknown users as pending.

    Resolution order:
      1. If effective whitelist for `channel_id` is disabled -> allow immediately.
      2. If `channel_id > 0` and an exact `(platform, channel_id, user_id)` record exists -> enforce its status.
      3. If a platform-wide `(platform, 0, user_id)` record exists with 'approved' or 'blocked' (or channel_id == 0)
         -> enforce its status.
      4. Otherwise auto-register `(platform, channel_id, user_id)` as 'pending'.
    """
    cid = max(0, int(channel_id or 0))
    policy = resolve_channel_whitelist_policy(cid)
    if not policy["effective_enabled"]:
        return True, "approved", None

    plat = (platform or "").strip().lower()
    uid = str(user_id or "").strip()[:128]
    if plat not in VALID_PLATFORMS or not uid:
        return False, "rejected", None

    uname = (username or "").strip()[:120]
    dname = (display_name or "").strip()[:120]
    cref = (channel_ref or policy["channel_name"] or "").strip()[:120]
    cmd = (command or "").strip()[:40]
    now_iso = utc_now_iso()

    with db.connection() as conn:
        ch_row = None
        if cid > 0:
            ch_row = conn.execute(
                "SELECT * FROM bot_users WHERE platform = ? AND channel_id = ? AND user_id = ?",
                (plat, cid, uid),
            ).fetchone()

        global_row = conn.execute(
            "SELECT * FROM bot_users WHERE platform = ? AND channel_id = 0 AND user_id = ?",
            (plat, uid),
        ).fetchone()

        target_row = None
        if ch_row is not None:
            target_row = ch_row
        elif global_row is not None:
            g_status = (global_row["status"] or "pending").strip().lower()
            if cid == 0 or g_status in {"approved", "blocked"}:
                target_row = global_row

        if target_row is not None:
            row_status = (target_row["status"] or "pending").strip().lower()
            merged_uname = uname or (target_row["username"] or "")
            merged_dname = dname or (target_row["display_name"] or "")
            merged_cref = cref or (target_row["last_channel_ref"] or "")

            if row_status == "approved":
                conn.execute(
                    """
                    UPDATE bot_users
                    SET username = ?, display_name = ?, last_channel_ref = ?,
                        last_command = ?, last_seen_at = ?
                    WHERE id = ?
                    """,
                    (merged_uname, merged_dname, merged_cref, cmd, now_iso, target_row["id"]),
                )
                return True, "approved", None

            conn.execute(
                """
                UPDATE bot_users
                SET username = ?, display_name = ?, last_channel_ref = ?,
                    last_command = ?, attempt_count = attempt_count + 1, last_seen_at = ?
                WHERE id = ?
                """,
                (merged_uname, merged_dname, merged_cref, cmd, now_iso, target_row["id"]),
            )
            if row_status == "blocked":
                return False, "blocked", None

            notice = _emit_pending_notice_with_cooldown(
                plat,
                int(target_row["channel_id"] or 0),
                uid,
                channel_name=policy["channel_name"],
            )
            return False, "pending", notice

        conn.execute(
            """
            INSERT INTO bot_users (
                platform, channel_id, user_id, username, display_name, last_channel_ref,
                last_command, status, note, attempt_count, requested_at,
                last_seen_at, decided_at, decided_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', '', 1, ?, ?, '', '')
            """,
            (plat, cid, uid, uname, dname, cref, cmd, now_iso, now_iso),
        )

    with _PENDING_COOLDOWN_LOCK:
        _PENDING_LAST_REPLIED[(plat, cid, uid)] = time.monotonic()
    return False, "pending", _build_pending_notice(plat, uid, channel_name=policy["channel_name"])


def list_bot_users(
    status: str = "",
    platform: str = "",
    channel_id: int | None = None,
    include_global: bool = False,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    st = (status or "").strip().lower()
    if st:
        clauses.append("bu.status = ?")
        params.append(st)

    plat = (platform or "").strip().lower()
    if plat:
        clauses.append("bu.platform = ?")
        params.append(plat)

    if channel_id is not None:
        cid = max(0, int(channel_id))
        if cid > 0 and include_global:
            clauses.append("(bu.channel_id = ? OR bu.channel_id = 0)")
            params.append(cid)
        else:
            clauses.append("bu.channel_id = ?")
            params.append(cid)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = (
        "SELECT bu.*, COALESCE(c.name, '') AS channel_name "
        "FROM bot_users bu "
        "LEFT JOIN channels c ON c.id = bu.channel_id "
        f"{where_sql} "
        "ORDER BY CASE bu.status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END, "
        "bu.last_seen_at DESC, bu.id DESC"
    )
    with db.connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_bot_user_counts(platform: str = "", channel_id: int | None = None) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    plat = (platform or "").strip().lower()
    if plat in VALID_PLATFORMS:
        clauses.append("platform = ?")
        params.append(plat)
    if channel_id is not None:
        clauses.append("channel_id = ?")
        params.append(max(0, int(channel_id)))
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    counts: dict[str, Any] = {
        "pending": 0,
        "approved": 0,
        "blocked": 0,
        "total": 0,
        "by_platform": {
            "telegram": {"pending": 0, "approved": 0, "blocked": 0, "total": 0},
            "discord": {"pending": 0, "approved": 0, "blocked": 0, "total": 0},
            "synology": {"pending": 0, "approved": 0, "blocked": 0, "total": 0},
        },
    }
    with db.connection() as conn:
        rows = conn.execute(
            f"SELECT status, COUNT(*) AS cnt FROM bot_users {where_sql} GROUP BY status",
            params,
        ).fetchall()
        plat_rows = conn.execute(
            "SELECT platform, status, COUNT(*) AS cnt FROM bot_users GROUP BY platform, status"
        ).fetchall()

    for row in rows:
        st = (row["status"] or "").strip().lower()
        cnt = int(row["cnt"] or 0)
        if st in {"pending", "approved", "blocked"}:
            counts[st] = cnt
        counts["total"] += cnt

    for row in plat_rows:
        p_key = (row["platform"] or "").strip().lower()
        st = (row["status"] or "").strip().lower()
        cnt = int(row["cnt"] or 0)
        if p_key in counts["by_platform"]:
            if st in {"pending", "approved", "blocked"}:
                counts["by_platform"][p_key][st] = cnt
            counts["by_platform"][p_key]["total"] += cnt

    return counts


def get_pending_bot_users_count() -> int:
    with db.connection() as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM bot_users WHERE status = 'pending'").fetchone()
    return int(row["cnt"] or 0) if row else 0


def get_bot_user(bot_user_id: int) -> dict[str, Any] | None:
    with db.connection() as conn:
        row = conn.execute(
            """
            SELECT bu.*, COALESCE(c.name, '') AS channel_name
            FROM bot_users bu
            LEFT JOIN channels c ON c.id = bu.channel_id
            WHERE bu.id = ?
            """,
            (bot_user_id,),
        ).fetchone()
    return _row_to_dict(row) if row else None


def _validate_channel_scope(conn: Any, platform: str, channel_id: int) -> str:
    """Validate that channel_id is 0 or belongs to an existing channel of the given platform."""
    if channel_id <= 0:
        return ""
    ch = conn.execute("SELECT id, platform, name FROM channels WHERE id = ?", (channel_id,)).fetchone()
    if ch is None:
        raise ValueError(f"존재하지 않는 알림 채널입니다 (ID: {channel_id}).")
    if (ch["platform"] or "").strip().lower() != platform:
        raise ValueError(f"선택한 채널({ch['name']})의 플랫폼({ch['platform']})이 {platform}과 일치하지 않습니다.")
    return ch["name"] or ""


def upsert_bot_user(
    platform: str,
    user_id: str,
    *,
    channel_id: int = 0,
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
    cid = max(0, int(channel_id or 0))

    uname = (username or "").strip()[:120]
    dname = (display_name or "").strip()[:120]
    note_val = (note or "").strip()[:500]
    now_iso = utc_now_iso()
    decided_at = now_iso if st in {"approved", "blocked"} else ""
    decided_by_val = (decided_by or "").strip()[:80] if st in {"approved", "blocked"} else ""

    with db.connection() as conn:
        ch_name = _validate_channel_scope(conn, plat, cid)
        conn.execute(
            """
            INSERT INTO bot_users (
                platform, channel_id, user_id, username, display_name, last_channel_ref,
                last_command, status, note, attempt_count, requested_at,
                last_seen_at, decided_at, decided_by
            ) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, 0, ?, ?, ?, ?)
            ON CONFLICT(platform, channel_id, user_id) DO UPDATE SET
                status = excluded.status,
                username = CASE WHEN excluded.username != '' THEN excluded.username ELSE bot_users.username END,
                display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE bot_users.display_name END,
                note = CASE WHEN excluded.note != '' THEN excluded.note ELSE bot_users.note END,
                decided_at = excluded.decided_at,
                decided_by = excluded.decided_by
            """,
            (plat, cid, uid, uname, dname, ch_name, st, note_val, now_iso, now_iso, decided_at, decided_by_val),
        )
        row = conn.execute(
            """
            SELECT bu.*, COALESCE(c.name, '') AS channel_name
            FROM bot_users bu
            LEFT JOIN channels c ON c.id = bu.channel_id
            WHERE bu.platform = ? AND bu.channel_id = ? AND bu.user_id = ?
            """,
            (plat, cid, uid),
        ).fetchone()

    if st != "pending":
        _clear_pending_cooldown(plat, uid, None if cid == 0 else cid)

    assert row is not None
    return _row_to_dict(row)


def update_bot_user(
    bot_user_id: int,
    *,
    status: str | None = None,
    note: str | None = None,
    channel_id: int | None = None,
    decided_by: str = "",
) -> dict[str, Any] | None:
    with db.connection() as conn:
        existing = conn.execute("SELECT * FROM bot_users WHERE id = ?", (bot_user_id,)).fetchone()
        if existing is None:
            return None

        plat = existing["platform"]
        uid = existing["user_id"]
        new_cid = int(existing["channel_id"] or 0) if channel_id is None else max(0, int(channel_id))
        if channel_id is not None:
            _validate_channel_scope(conn, plat, new_cid)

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

        # If changing channel_id (e.g. promoting a per-channel user to global channel_id=0)
        # and a row with (platform, new_cid, user_id) already exists, merge cleanly.
        target_id = bot_user_id
        if new_cid != int(existing["channel_id"] or 0):
            conflict = conn.execute(
                "SELECT id FROM bot_users WHERE platform = ? AND channel_id = ? AND user_id = ? AND id != ?",
                (plat, new_cid, uid, bot_user_id),
            ).fetchone()
            if conflict is not None:
                target_id = int(conflict["id"])
                conn.execute(
                    """
                    UPDATE bot_users
                    SET status = ?, note = ?, decided_at = ?, decided_by = ?,
                        username = CASE WHEN username != '' THEN username ELSE ? END,
                        display_name = CASE WHEN display_name != '' THEN display_name ELSE ? END
                    WHERE id = ?
                    """,
                    (
                        new_status,
                        new_note,
                        new_decided_at,
                        new_decided_by,
                        existing["username"] or "",
                        existing["display_name"] or "",
                        target_id,
                    ),
                )
                conn.execute("DELETE FROM bot_users WHERE id = ?", (bot_user_id,))
            else:
                conn.execute(
                    """
                    UPDATE bot_users
                    SET channel_id = ?, status = ?, note = ?, decided_at = ?, decided_by = ?
                    WHERE id = ?
                    """,
                    (new_cid, new_status, new_note, new_decided_at, new_decided_by, bot_user_id),
                )
        else:
            conn.execute(
                """
                UPDATE bot_users
                SET status = ?, note = ?, decided_at = ?, decided_by = ?
                WHERE id = ?
                """,
                (new_status, new_note, new_decided_at, new_decided_by, bot_user_id),
            )

        updated = conn.execute(
            """
            SELECT bu.*, COALESCE(c.name, '') AS channel_name
            FROM bot_users bu
            LEFT JOIN channels c ON c.id = bu.channel_id
            WHERE bu.id = ?
            """,
            (target_id,),
        ).fetchone()

    if new_status != "pending":
        _clear_pending_cooldown(plat, uid, None if new_cid == 0 else new_cid)

    return _row_to_dict(updated) if updated else None


def delete_bot_user(bot_user_id: int) -> bool:
    with db.connection() as conn:
        existing = conn.execute(
            "SELECT platform, channel_id, user_id FROM bot_users WHERE id = ?",
            (bot_user_id,),
        ).fetchone()
        if existing is None:
            return False
        conn.execute("DELETE FROM bot_users WHERE id = ?", (bot_user_id,))

    _clear_pending_cooldown(existing["platform"], existing["user_id"], int(existing["channel_id"] or 0))
    return True
