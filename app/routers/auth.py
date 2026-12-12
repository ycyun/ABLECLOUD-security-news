from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.database import db
from app.network_policy import extract_client_ip, is_https_request
from app.security import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    SlidingWindowRateLimiter,
    create_session_token,
    require_auth,
    validate_session_against_db,
    verify_login_password,
    verify_password,
)
from app.services.activity_logger import record_auth_log

router = APIRouter(prefix="/api/auth", tags=["auth"])

AUTH_RATE_WINDOW_SEC = 300.0
AUTH_MAX_USER_IP_FAILURES = 8
AUTH_MAX_IP_FAILURES = 15

_auth_rate_limiter = SlidingWindowRateLimiter()


def reset_auth_rate_limits() -> None:
    """Clear in-memory auth brute-force rate limit buckets (used in tests)."""
    _auth_rate_limiter.reset()


def _user_ip_bucket(client_ip: str, username: str) -> str:
    return f"user:{client_ip or 'unknown'}:{(username or '').strip().lower()}"


def _ip_bucket(client_ip: str) -> str:
    return f"ip:{client_ip or 'unknown'}"


def _check_auth_rate_limit(client_ip: str, username: str) -> None:
    limited_ip, retry_ip = _auth_rate_limiter.is_limited(
        _ip_bucket(client_ip), AUTH_MAX_IP_FAILURES, AUTH_RATE_WINDOW_SEC
    )
    limited_user, retry_user = _auth_rate_limiter.is_limited(
        _user_ip_bucket(client_ip, username), AUTH_MAX_USER_IP_FAILURES, AUTH_RATE_WINDOW_SEC
    )
    if limited_ip or limited_user:
        retry_after = max(retry_ip if limited_ip else 0, retry_user if limited_user else 0)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"인증 시도 횟수가 초과되었습니다. {retry_after}초 후 다시 시도하세요.",
            headers={"Retry-After": str(retry_after)},
        )


def _record_auth_failure(client_ip: str, username: str) -> None:
    _auth_rate_limiter.record_attempt(_ip_bucket(client_ip), AUTH_RATE_WINDOW_SEC)
    _auth_rate_limiter.record_attempt(_user_ip_bucket(client_ip, username), AUTH_RATE_WINDOW_SEC)


def _reset_auth_user_bucket(client_ip: str, username: str) -> None:
    # Reset only the (client_ip, username) bucket; never reset the IP-wide bucket.
    _auth_rate_limiter.reset(_user_ip_bucket(client_ip, username))


class AuthSetupCredentials(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=10, max_length=128)


class AuthCredentials(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=10, max_length=128)


def _set_session_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )


def _delete_session_cookie(request: Request, response: Response) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
    )


@router.get("/status")
def auth_status(vw_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME)) -> dict[str, Any]:
    auth_enabled = db.get_setting("auth_enabled", "true").lower() == "true"
    has_user = db.has_any_user()
    payload = validate_session_against_db(vw_session) if vw_session else None
    authenticated = (not auth_enabled) or (payload is not None)
    return {
        "auth_enabled": auth_enabled,
        "needs_setup": auth_enabled and not has_user,
        "authenticated": authenticated,
        "username": payload["u"] if payload else ("anonymous" if not auth_enabled else None),
        "branding": db.get_branding(),
    }


@router.post("/setup")
def setup_admin(body: AuthSetupCredentials, request: Request, response: Response) -> dict[str, Any]:
    if db.has_any_user():
        record_auth_log(
            event_type="setup",
            username=body.username.strip(),
            status="failed",
            request=request,
            detail="관리자 계정이 이미 설정되어 있습니다.",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="관리자 계정이 이미 설정되어 있습니다.")
    user = db.create_user(body.username, body.password)
    token = create_session_token(user["id"], user["username"], int(user.get("token_version", 1)))
    _set_session_cookie(request, response, token)
    record_auth_log(
        event_type="setup",
        username=user["username"],
        status="success",
        request=request,
        detail="최초 관리자 계정 설정 완료",
    )
    return {"ok": True, "username": user["username"]}


@router.post("/login")
def login(body: AuthCredentials, request: Request, response: Response) -> dict[str, Any]:
    username = body.username.strip()
    client_ip = extract_client_ip(request)
    _check_auth_rate_limit(client_ip, username)

    user = db.get_user_by_username(username)
    if not verify_login_password(user, body.password):
        _record_auth_failure(client_ip, username)
        record_auth_log(
            event_type="login",
            username=username,
            status="failed",
            request=request,
            detail="아이디 또는 비밀번호 불일치",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="아이디 또는 비밀번호가 올바르지 않습니다.")

    _reset_auth_user_bucket(client_ip, username)
    token = create_session_token(user["id"], user["username"], int(user.get("token_version", 1)))
    _set_session_cookie(request, response, token)
    record_auth_log(
        event_type="login",
        username=user["username"],
        status="success",
        request=request,
        detail="로그인 성공",
    )
    return {"ok": True, "username": user["username"]}


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    vw_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
) -> dict[str, Any]:
    payload = validate_session_against_db(vw_session) if vw_session else None
    username = payload["u"] if payload else "anonymous"
    _delete_session_cookie(request, response)
    record_auth_log(
        event_type="logout",
        username=username,
        status="success",
        request=request,
        detail="로그아웃",
    )
    return {"ok": True}


@router.post("/logout-all")
def logout_all(
    request: Request,
    response: Response,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    if user_ctx.get("uid"):
        db.bump_user_token_version(int(user_ctx["uid"]))
    _delete_session_cookie(request, response)
    record_auth_log(
        event_type="logout_all",
        username=str(user_ctx.get("u") or "anonymous"),
        status="success",
        request=request,
        detail="모든 기기에서 로그아웃",
    )
    return {"ok": True}


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    request: Request,
    response: Response,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    client_ip = extract_client_ip(request)
    actor_username = str(user_ctx.get("u") or "")
    _check_auth_rate_limit(client_ip, actor_username)

    if not user_ctx.get("uid"):
        record_auth_log(
            event_type="change_password",
            username=actor_username or "anonymous",
            status="failed",
            request=request,
            detail="로그인된 계정이 없습니다.",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="로그인된 계정이 없습니다.")

    user = db.get_user_by_id(int(user_ctx["uid"]))
    if not user or not verify_password(body.current_password, user["password_hash"], user["salt"]):
        _record_auth_failure(client_ip, user["username"] if user else actor_username)
        record_auth_log(
            event_type="change_password",
            username=user["username"] if user else actor_username,
            status="failed",
            request=request,
            detail="현재 비밀번호 불일치",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="현재 비밀번호가 일치하지 않습니다.")

    _reset_auth_user_bucket(client_ip, user["username"])
    new_token_version = db.update_user_password(user["id"], body.new_password)
    new_token = create_session_token(user["id"], user["username"], new_token_version)
    _set_session_cookie(request, response, new_token)
    record_auth_log(
        event_type="change_password",
        username=user["username"],
        status="success",
        request=request,
        detail="관리자 비밀번호 변경 완료",
    )
    return {"ok": True}
