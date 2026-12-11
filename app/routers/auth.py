from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.database import db
from app.security import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    create_session_token,
    require_auth,
    verify_password,
    verify_session_token,
)
from app.services.activity_logger import record_auth_log

router = APIRouter(prefix="/api/auth", tags=["auth"])


class AuthCredentials(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=4, max_length=128)


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )


@router.get("/status")
def auth_status(vw_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME)) -> dict[str, Any]:
    auth_enabled = db.get_setting("auth_enabled", "true").lower() == "true"
    has_user = db.has_any_user()
    payload = verify_session_token(vw_session) if vw_session else None
    authenticated = (not auth_enabled) or (payload is not None)
    return {
        "auth_enabled": auth_enabled,
        "needs_setup": auth_enabled and not has_user,
        "authenticated": authenticated,
        "username": payload["u"] if payload else ("anonymous" if not auth_enabled else None),
    }


@router.post("/setup")
def setup_admin(body: AuthCredentials, request: Request, response: Response) -> dict[str, Any]:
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
    token = create_session_token(user["id"], user["username"])
    _set_session_cookie(response, token)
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
    user = db.get_user_by_username(username)
    if not user or not verify_password(body.password, user["password_hash"], user["salt"]):
        record_auth_log(
            event_type="login",
            username=username,
            status="failed",
            request=request,
            detail="아이디 또는 비밀번호 불일치",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="아이디 또는 비밀번호가 올바르지 않습니다.")
    token = create_session_token(user["id"], user["username"])
    _set_session_cookie(response, token)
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
    payload = verify_session_token(vw_session) if vw_session else None
    username = payload["u"] if payload else "anonymous"
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    record_auth_log(
        event_type="logout",
        username=username,
        status="success",
        request=request,
        detail="로그아웃",
    )
    return {"ok": True}


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    request: Request,
    user_ctx: dict[str, Any] = Depends(require_auth),
) -> dict[str, Any]:
    if not user_ctx.get("uid"):
        record_auth_log(
            event_type="change_password",
            username=str(user_ctx.get("u") or "anonymous"),
            status="failed",
            request=request,
            detail="로그인된 계정이 없습니다.",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="로그인된 계정이 없습니다.")
    user = db.get_user_by_id(int(user_ctx["uid"]))
    if not user or not verify_password(body.current_password, user["password_hash"], user["salt"]):
        record_auth_log(
            event_type="change_password",
            username=user["username"] if user else str(user_ctx.get("u") or ""),
            status="failed",
            request=request,
            detail="현재 비밀번호 불일치",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="현재 비밀번호가 일치하지 않습니다.")
    db.update_user_password(user["id"], body.new_password)
    record_auth_log(
        event_type="change_password",
        username=user["username"],
        status="success",
        request=request,
        detail="관리자 비밀번호 변경 완료",
    )
    return {"ok": True}
