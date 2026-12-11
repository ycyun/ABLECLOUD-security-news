from __future__ import annotations

import json
from typing import Any

from app.database import db

DELIVERY_PLATFORMS = ("synology", "telegram", "discord")
DELIVERY_SETTING_KEY = "channel_delivery_defaults"
DELIVERY_OVERRIDE_KEYS = ("send_interval_sec", "retry_delay_sec", "max_retries")

DEFAULT_PLATFORM_DELIVERY_SETTINGS: dict[str, dict[str, float | int]] = {
    "synology": {"send_interval_sec": 2.5, "retry_delay_sec": 3.0, "max_retries": 3},
    "telegram": {"send_interval_sec": 0.5, "retry_delay_sec": 2.0, "max_retries": 2},
    "discord": {"send_interval_sec": 1.0, "retry_delay_sec": 2.0, "max_retries": 2},
}

MIN_SEND_INTERVAL_SEC = 0.0
MAX_SEND_INTERVAL_SEC = 120.0
MIN_RETRY_DELAY_SEC = 0.5
MAX_RETRY_DELAY_SEC = 300.0
MIN_MAX_RETRIES = 0
MAX_MAX_RETRIES = 10


def _clamp_send_interval(val: Any) -> float:
    try:
        num = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError("발송 간격(초)은 숫자로 입력해야 합니다.") from exc
    return round(max(MIN_SEND_INTERVAL_SEC, min(MAX_SEND_INTERVAL_SEC, num)), 2)


def _clamp_retry_delay(val: Any) -> float:
    try:
        num = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError("재발송 지연 시간(초)은 숫자로 입력해야 합니다.") from exc
    return round(max(MIN_RETRY_DELAY_SEC, min(MAX_RETRY_DELAY_SEC, num)), 2)


def _clamp_max_retries(val: Any) -> int:
    try:
        num = int(float(val))
    except (TypeError, ValueError) as exc:
        raise ValueError("최대 재시도 횟수는 정수로 입력해야 합니다.") from exc
    return max(MIN_MAX_RETRIES, min(MAX_MAX_RETRIES, num))


def normalize_optional_override_value(key: str, val: Any) -> float | int | None:
    if val is None:
        return None
    if isinstance(val, str) and not val.strip():
        return None
    if key == "send_interval_sec":
        return _clamp_send_interval(val)
    if key == "retry_delay_sec":
        return _clamp_retry_delay(val)
    if key == "max_retries":
        return _clamp_max_retries(val)
    raise ValueError(f"알 수 없는 발송 지연 설정 키입니다: {key}")


def normalize_platform_policy(raw: dict[str, Any] | None, platform: str) -> dict[str, float | int]:
    base = DEFAULT_PLATFORM_DELIVERY_SETTINGS.get(
        platform,
        {"send_interval_sec": 1.0, "retry_delay_sec": 2.0, "max_retries": 2},
    )
    src = raw if isinstance(raw, dict) else {}
    return {
        "send_interval_sec": (
            _clamp_send_interval(src["send_interval_sec"])
            if src.get("send_interval_sec") not in (None, "")
            else float(base["send_interval_sec"])
        ),
        "retry_delay_sec": (
            _clamp_retry_delay(src["retry_delay_sec"])
            if src.get("retry_delay_sec") not in (None, "")
            else float(base["retry_delay_sec"])
        ),
        "max_retries": (
            _clamp_max_retries(src["max_retries"])
            if src.get("max_retries") not in (None, "")
            else int(base["max_retries"])
        ),
    }


def get_platform_delivery_defaults() -> dict[str, dict[str, float | int]]:
    raw_str = db.get_setting(DELIVERY_SETTING_KEY, "")
    parsed = db.parse_json_field(raw_str, {})
    if not isinstance(parsed, dict):
        parsed = {}
    return {
        plat: normalize_platform_policy(parsed.get(plat), plat)
        for plat in DELIVERY_PLATFORMS
    }


def save_platform_delivery_defaults(updates: dict[str, Any]) -> dict[str, dict[str, float | int]]:
    current = get_platform_delivery_defaults()
    for plat, patch in (updates or {}).items():
        if plat not in DELIVERY_PLATFORMS or not isinstance(patch, dict):
            continue
        merged = dict(current[plat])
        for key in DELIVERY_OVERRIDE_KEYS:
            if key in patch and patch[key] not in (None, ""):
                merged[key] = normalize_optional_override_value(key, patch[key])
        current[plat] = normalize_platform_policy(merged, plat)
    db.set_setting(DELIVERY_SETTING_KEY, json.dumps(current, ensure_ascii=False))
    return current


def extract_channel_delivery_override(cfg: dict[str, Any] | None) -> dict[str, float | int | None]:
    src = cfg if isinstance(cfg, dict) else {}
    out: dict[str, float | int | None] = {}
    for key in DELIVERY_OVERRIDE_KEYS:
        try:
            out[key] = normalize_optional_override_value(key, src.get(key))
        except ValueError:
            out[key] = None
    return out


def resolve_channel_delivery_policy(
    channel: dict[str, Any],
    platform_defaults: dict[str, dict[str, float | int]] | None = None,
) -> dict[str, Any]:
    platform = str(channel.get("platform") or "")
    defaults_map = platform_defaults if platform_defaults is not None else get_platform_delivery_defaults()
    base = normalize_platform_policy(defaults_map.get(platform), platform)
    overrides = extract_channel_delivery_override(channel.get("config"))

    uses_override = any(overrides[k] is not None for k in DELIVERY_OVERRIDE_KEYS)
    return {
        "send_interval_sec": (
            float(overrides["send_interval_sec"])
            if overrides["send_interval_sec"] is not None
            else float(base["send_interval_sec"])
        ),
        "retry_delay_sec": (
            float(overrides["retry_delay_sec"])
            if overrides["retry_delay_sec"] is not None
            else float(base["retry_delay_sec"])
        ),
        "max_retries": (
            int(overrides["max_retries"])
            if overrides["max_retries"] is not None
            else int(base["max_retries"])
        ),
        "uses_override": uses_override,
    }


def build_retry_schedule(retry_delay_sec: float, max_retries: int) -> tuple[float, ...]:
    count = max(MIN_MAX_RETRIES, min(MAX_MAX_RETRIES, int(max_retries)))
    if count <= 0:
        return ()
    base = _clamp_retry_delay(retry_delay_sec)
    return tuple(round(min(MAX_RETRY_DELAY_SEC, base * (idx + 1)), 2) for idx in range(count))


def parse_retry_after_header(value: str | None) -> float | None:
    if not value:
        return None
    try:
        parsed = float(value.strip())
        if parsed > 0:
            return min(MAX_RETRY_DELAY_SEC, parsed)
    except ValueError:
        return None
    return None
