from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

import httpx
from fastapi import Request

from app.config import settings

logger = logging.getLogger(__name__)


class OutboundPolicyError(ValueError):
    pass


ALWAYS_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("::/128"),
)

METADATA_HOSTNAMES = frozenset({"metadata.google.internal", "metadata.goog"})


def parse_ip_cidr_list(
    raw: str | list[str] | None,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse IP/CIDR entries from list, JSON array, bracketed string, or comma/newline/whitespace text."""
    if raw is None:
        return []

    tokens: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, str):
                raise ValueError(f"유효하지 않은 IP/CIDR 항목입니다: {item!r}")
            cleaned = item.strip()
            if cleaned:
                tokens.append(cleaned)
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        parsed_json = None
        if text.startswith("[") and text.endswith("]"):
            try:
                parsed_json = json.loads(text)
            except ValueError:
                parsed_json = None
            if isinstance(parsed_json, list):
                for item in parsed_json:
                    if not isinstance(item, str):
                        raise ValueError(f"유효하지 않은 IP/CIDR 항목입니다: {item!r}")
                    cleaned = item.strip()
                    if cleaned:
                        tokens.append(cleaned)
            else:
                text = text[1:-1]
        if not isinstance(parsed_json, list):
            for part in re.split(r"[\s,;]+", text):
                cleaned = part.strip().strip("\"'")
                if cleaned:
                    tokens.append(cleaned)
    else:
        raise ValueError(f"지원하지 않는 IP/CIDR 입력 형식입니다: {type(raw).__name__}")

    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for tok in tokens:
        try:
            networks.append(ipaddress.ip_network(tok, strict=False))
        except ValueError as exc:
            raise ValueError(f"유효하지 않은 IP 또는 CIDR 표기입니다: {tok}") from exc
    return networks


def normalize_cidr_setting(raw: str | list[str] | None) -> str:
    networks = parse_ip_cidr_list(raw)
    return ", ".join(str(net) for net in networks)


def _unwrap_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        if ip_obj.scope_id:
            return ipaddress.IPv6Address(ip_obj.packed)
    return ip_obj


_INET_HEX_RE = re.compile(r"0[xX][0-9a-fA-F]+")
_INET_OCT_RE = re.compile(r"0[0-7]+")
_INET_DEC_RE = re.compile(r"0|[1-9][0-9]*")


def _parse_inet_aton(ip_str: str) -> ipaddress.IPv4Address | None:
    """Parse alternate IPv4 notations (decimal int, hex, octal, shorthand dotted) using POSIX inet_aton rules."""
    parts = ip_str.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    values: list[int] = []
    for part in parts:
        if not part:
            return None
        if _INET_HEX_RE.fullmatch(part):
            val = int(part, 16)
        elif _INET_OCT_RE.fullmatch(part):
            val = int(part, 8)
        elif _INET_DEC_RE.fullmatch(part):
            val = int(part, 10)
        else:
            return None
        values.append(val)

    for val in values[:-1]:
        if not (0 <= val <= 255):
            return None

    last = values[-1]
    n = len(values)
    if n == 1:
        if not (0 <= last <= 0xFFFFFFFF):
            return None
        addr = last
    elif n == 2:
        if not (0 <= last <= 0xFFFFFF):
            return None
        addr = (values[0] << 24) | last
    elif n == 3:
        if not (0 <= last <= 0xFFFF):
            return None
        addr = (values[0] << 24) | (values[1] << 16) | last
    else:
        if not (0 <= last <= 255):
            return None
        addr = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | last

    return ipaddress.IPv4Address(addr)


def _parse_unwrapped_ip(
    ip_str: str | None,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = (ip_str or "").strip()
    if not cleaned:
        return None
    try:
        return _unwrap_ip(ipaddress.ip_address(cleaned))
    except ValueError:
        return _parse_inet_aton(cleaned)


def _ip_in_networks(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    | list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    return any(ip_obj.version == net.version and ip_obj in net for net in networks)


def _safe_parse_cidrs(
    raw: str | list[str] | None, fallback: str = ""
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    try:
        return parse_ip_cidr_list(raw)
    except ValueError:
        if fallback:
            try:
                return parse_ip_cidr_list(fallback)
            except ValueError:
                return []
        return []


def is_ip_allowed_outbound(
    ip_str: str,
    *,
    blocked_cidrs: str | list[str] | None = None,
    allowed_cidrs: str | list[str] | None = None,
) -> tuple[bool, str]:
    ip_obj = _parse_unwrapped_ip(ip_str)
    if ip_obj is None:
        return False, "invalid_ip"

    if _ip_in_networks(ip_obj, ALWAYS_BLOCKED_NETWORKS):
        return False, "always_blocked"

    if allowed_cidrs is None:
        from app.database import db

        raw_allowed: str | list[str] | None = db.get_setting(
            "outbound_allowed_cidrs", settings.outbound_allowed_cidrs
        )
    else:
        raw_allowed = allowed_cidrs
    allowed_nets = _safe_parse_cidrs(raw_allowed, settings.outbound_allowed_cidrs)
    if _ip_in_networks(ip_obj, allowed_nets):
        return True, "allowed_exception"

    if blocked_cidrs is None:
        from app.database import db

        raw_blocked: str | list[str] | None = db.get_setting(
            "outbound_blocked_cidrs", settings.outbound_blocked_cidrs
        )
    else:
        raw_blocked = blocked_cidrs
    blocked_nets = _safe_parse_cidrs(raw_blocked, settings.outbound_blocked_cidrs)
    if _ip_in_networks(ip_obj, blocked_nets):
        return False, "outbound_blocked"

    return True, "public_ok"


def validate_outbound_url(
    url: str,
    *,
    allow_dns_failure: bool = True,
    blocked_cidrs: str | list[str] | None = None,
    allowed_cidrs: str | list[str] | None = None,
) -> str:
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise OutboundPolicyError("URL은 http:// 또는 https:// 형식이어야 합니다.")

    hostname = parsed.hostname.strip().rstrip(".").lower()
    if hostname in METADATA_HOSTNAMES:
        raise OutboundPolicyError(f"아웃바운드 정책에 의해 차단된 메타데이터 호스트입니다: {hostname}")

    if _parse_unwrapped_ip(hostname) is not None:
        ok, reason = is_ip_allowed_outbound(
            hostname, blocked_cidrs=blocked_cidrs, allowed_cidrs=allowed_cidrs
        )
        if not ok:
            raise OutboundPolicyError(
                f"아웃바운드 네트워크 정책에 의해 차단된 IP입니다 ({hostname}: {reason})."
            )
        return cleaned

    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        addrinfos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        if not allow_dns_failure:
            raise OutboundPolicyError(f"호스트 DNS 조회에 실패했습니다 ({hostname}): {exc}") from exc
        return cleaned

    for _family, _socktype, _proto, _canonname, sockaddr in addrinfos:
        if not sockaddr:
            continue
        resolved_ip = str(sockaddr[0])
        ok, reason = is_ip_allowed_outbound(
            resolved_ip, blocked_cidrs=blocked_cidrs, allowed_cidrs=allowed_cidrs
        )
        if not ok:
            raise OutboundPolicyError(
                f"아웃바운드 네트워크 정책에 의해 차단된 대상입니다 ({hostname} -> {resolved_ip}: {reason})."
            )

    return cleaned


def _format_size_limit_error(max_bytes: int) -> str:
    if max_bytes % (1024 * 1024) == 0 and max_bytes >= 1024 * 1024:
        return f"응답 크기가 허용 한도({max_bytes // (1024 * 1024)}MB)를 초과했습니다."
    return f"응답 크기가 허용 한도({max_bytes} bytes)를 초과했습니다."


async def safe_async_request(
    method: str,
    url: str,
    *,
    client: httpx.AsyncClient | None = None,
    timeout: float = 15.0,
    verify: bool = True,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    data: Any = None,
    max_redirects: int = 5,
    max_bytes: int = 5 * 1024 * 1024,
    url_validator: Callable[[str], str] | None = None,
) -> httpx.Response:
    """Execute an async HTTP request with SSRF checks, manual redirect validation, and response size cap."""
    current_url = url
    cur_method = method.upper()
    cur_headers: dict[str, str] | None = dict(headers) if headers is not None else None
    cur_params = params
    cur_json = json_body
    cur_data = data
    _sensitive_redirect_headers = {
        "authorization",
        "proxy-authorization",
        "cookie",
        "apikey",
        "x-api-key",
        "x-goog-api-key",
    }

    async def _run_with_client(active_client: httpx.AsyncClient) -> httpx.Response:
        nonlocal current_url, cur_method, cur_headers, cur_params, cur_json, cur_data

        for hop in range(max_redirects + 1):
            current_url = validate_outbound_url(current_url)
            if url_validator is not None:
                validated = url_validator(current_url)
                if isinstance(validated, str) and validated:
                    current_url = validated

            req_kwargs: dict[str, Any] = {}
            if cur_headers is not None:
                req_kwargs["headers"] = cur_headers
            if cur_params is not None:
                req_kwargs["params"] = cur_params
            if cur_json is not None:
                req_kwargs["json"] = cur_json
            if cur_data is not None:
                req_kwargs["data"] = cur_data

            stream_fn = getattr(active_client, "stream", None)
            if callable(stream_fn):
                async with stream_fn(
                    cur_method, current_url, follow_redirects=False, **req_kwargs
                ) as stream_resp:
                    content_len_hdr = stream_resp.headers.get("content-length")
                    if content_len_hdr is not None:
                        try:
                            if int(content_len_hdr) > max_bytes:
                                raise OutboundPolicyError(_format_size_limit_error(max_bytes))
                        except ValueError:
                            pass
                    chunks: list[bytes] = []
                    total_bytes = 0
                    async for chunk in stream_resp.aiter_bytes():
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            raise OutboundPolicyError(_format_size_limit_error(max_bytes))
                        chunks.append(chunk)
                    body = b"".join(chunks)
                    resp_headers = httpx.Headers(stream_resp.headers)
                    resp_headers.pop("content-encoding", None)
                    resp_headers.pop("content-length", None)
                    req_obj = getattr(stream_resp, "request", None) or httpx.Request(cur_method, current_url)
                    resp = httpx.Response(
                        status_code=stream_resp.status_code,
                        headers=resp_headers,
                        content=body,
                        request=req_obj,
                    )
            else:
                request_fn = getattr(active_client, "request", None)
                if callable(request_fn):
                    try:
                        resp = await request_fn(
                            cur_method, current_url, follow_redirects=False, **req_kwargs
                        )
                    except TypeError as exc:
                        if "follow_redirects" in str(exc):
                            resp = await request_fn(cur_method, current_url, **req_kwargs)
                        else:
                            raise
                elif cur_method == "GET" and callable(getattr(active_client, "get", None)):
                    resp = await active_client.get(current_url, **req_kwargs)
                elif cur_method == "POST" and callable(getattr(active_client, "post", None)):
                    resp = await active_client.post(current_url, **req_kwargs)
                else:
                    raise RuntimeError("HTTP 클라이언트가 stream/request/get/post 메서드를 지원하지 않습니다.")

                content_len_hdr = resp.headers.get("content-length") if getattr(resp, "headers", None) else None
                if content_len_hdr is not None:
                    try:
                        if int(content_len_hdr) > max_bytes:
                            raise OutboundPolicyError(_format_size_limit_error(max_bytes))
                    except ValueError:
                        pass
                body_bytes = getattr(resp, "content", b"") or b""
                if len(body_bytes) > max_bytes:
                    raise OutboundPolicyError(_format_size_limit_error(max_bytes))

            if resp.status_code in {301, 302, 303, 307, 308}:
                location = resp.headers.get("location")
                if location:
                    if hop >= max_redirects:
                        raise OutboundPolicyError(f"리다이렉트 허용 횟수({max_redirects}회)를 초과했습니다.")
                    next_url = urljoin(current_url, location)
                    parsed_cur = urlparse(current_url)
                    parsed_next = urlparse(next_url)
                    if (parsed_next.scheme.lower(), parsed_next.netloc.lower()) != (
                        parsed_cur.scheme.lower(),
                        parsed_cur.netloc.lower(),
                    ):
                        if cur_headers:
                            cur_headers = {
                                k: v
                                for k, v in cur_headers.items()
                                if k.lower() not in _sensitive_redirect_headers
                            }
                    current_url = next_url
                    cur_params = None
                    if resp.status_code == 303 or (resp.status_code in {301, 302} and cur_method == "POST"):
                        cur_method = "GET"
                        cur_json = None
                        cur_data = None
                    continue

            return resp

        raise OutboundPolicyError(f"리다이렉트 허용 횟수({max_redirects}회)를 초과했습니다.")

    if client is not None:
        return await _run_with_client(client)

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, verify=verify) as owned_client:
        return await _run_with_client(owned_client)


def _get_trusted_proxy_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    from app.database import db

    raw_trusted = db.get_setting("trusted_proxy_cidrs", settings.trusted_proxy_cidrs)
    return _safe_parse_cidrs(raw_trusted, settings.trusted_proxy_cidrs)


def is_trusted_proxy_peer(request: Request | None) -> bool:
    if request is None or not request.client or not request.client.host:
        return False
    peer_obj = _parse_unwrapped_ip(str(request.client.host).strip()[:64])
    if peer_obj is None:
        return False
    return _ip_in_networks(peer_obj, _get_trusted_proxy_networks())


def extract_client_ip(request: Request | None) -> str:
    """Extract client IP, trusting proxy headers only when direct peer is in trusted_proxy_cidrs."""
    if request is None:
        return ""

    peer_ip = str(request.client.host).strip()[:64] if request.client and request.client.host else ""
    peer_obj = _parse_unwrapped_ip(peer_ip)
    if peer_obj is None:
        return peer_ip

    trusted_nets = _get_trusted_proxy_networks()
    if not _ip_in_networks(peer_obj, trusted_nets):
        return peer_ip

    cf_ip = _parse_unwrapped_ip(request.headers.get("cf-connecting-ip"))
    if cf_ip is not None:
        return str(cf_ip)

    xff_raw = (request.headers.get("x-forwarded-for") or "").strip()
    if xff_raw:
        xff_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for part in xff_raw.split(","):
            parsed_ip = _parse_unwrapped_ip(part)
            if parsed_ip is not None:
                xff_ips.append(parsed_ip)
        if xff_ips:
            for candidate in reversed(xff_ips):
                if not _ip_in_networks(candidate, trusted_nets):
                    return str(candidate)
            return str(xff_ips[0])

    real_ip = _parse_unwrapped_ip(request.headers.get("x-real-ip"))
    if real_ip is not None:
        return str(real_ip)

    return peer_ip


def is_ip_blocked_inbound(client_ip: str) -> bool:
    ip_obj = _parse_unwrapped_ip(client_ip)
    if ip_obj is None:
        return False

    from app.database import db

    raw_blocked = db.get_setting("inbound_blocked_cidrs", settings.inbound_blocked_cidrs)
    blocked_nets = _safe_parse_cidrs(raw_blocked, settings.inbound_blocked_cidrs)
    return _ip_in_networks(ip_obj, blocked_nets)


def is_https_request(request: Request | None) -> bool:
    if request is None:
        return False
    if (request.url.scheme or "").lower() == "https":
        return True
    if is_trusted_proxy_peer(request):
        proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        return proto == "https"
    return False
