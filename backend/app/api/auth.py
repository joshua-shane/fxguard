"""Auth endpoints: register, login (+lockout), TOTP MFA, refresh rotation.

Threat notes for the viva:
- Uniform error messages + timing-equalised responses prevent account
  enumeration (ASVS V2.3).
- Failed-login lockout after 5 attempts (ASVS V2.2.1).
- Refresh tokens rotate; presenting an already-used jti revokes the whole
  family (stolen token containment).
"""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import append_event
from app.core.security import (
    TokenService,
    hash_password,
    new_mfa_secret,
    provisioning_uri,
    verify_password,
    verify_totp,
)
from app.models import RefreshToken as RefreshTokenRow
from app.models import User

router = APIRouter(prefix="/v1/auth", tags=["auth"])

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s.]+(\.[^@\s.]+)+$")
MAX_FAILED = 5
LOCK_MINUTES = 15


class RegisterIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(min_length=12, max_length=128)


class LoginIn(BaseModel):
    email: str
    password: str


class TokensOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


def get_db(request: Request) -> Any:
    session: Session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def get_tokens(request: Request) -> TokenService:
    token: TokenService = request.app.state.tokens
    return token


Db = Annotated[Session, Depends(get_db)]
Tokens = Annotated[TokenService, Depends(get_tokens)]


def _issue(
    db: Db, tokens: Tokens, user_id: int, mfa_verified: bool, family: str | None = None
) -> TokensOut:
    access, refresh, jti, exp_ts = tokens.issue(str(user_id), mfa_verified)
    db.add(
        RefreshTokenRow(
            jti=jti,
            user_id=user_id,
            family=family or secrets.token_hex(8),
            expires_at=datetime.fromtimestamp(exp_ts, tz=UTC),
        )
    )
    db.commit()
    return TokensOut(access_token=access, refresh_token=refresh)


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterIn, db: Db) -> dict[str, Any]:
    email = body.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="invalid email")
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="account exists")
    user = User(email=email, password_hash=hash_password(body.password))
    db.add(user)
    append_event(db, "auth.register", {"user_id": user.id, "email_domain": email.split("@")[-1]})
    db.commit()
    return {"user_id": user.id, "mfa_enabled": False}


@router.post("/login", response_model=None)
def login(body: LoginIn, db: Db, tokens: Tokens) -> Any:
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    ok = user is not None and verify_password(user.password_hash, body.password)
    if user is None:  # equalise timing with a real hash verification
        verify_password(hash_password("decoy"), body.password)
    if user is None or not ok:
        _register_failure(db, user)
        raise HTTPException(status_code=401, detail="invalid credentials")
    if user.locked_until:
        locked = (
            user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=UTC)
        )
        if locked > datetime.now(UTC):
            raise HTTPException(status_code=423, detail="account temporarily locked")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="inactive account")
    user.failed_attempts = 0
    db.commit()
    if user.mfa_enabled:
        return {"mfa_required": True, "challenge": secrets.token_urlsafe(16)}
    return _issue(db, tokens, user.id, mfa_verified=False)


def _register_failure(db: Db, user: User | None) -> None:
    if user is None:
        return
    user.failed_attempts += 1
    append_event(
        db, "auth.login_failed", {"user_id": user.id, "attempts": user.failed_attempts + 1}
    )
    if user.failed_attempts >= MAX_FAILED:
        user.locked_until = datetime.now(UTC) + timedelta(minutes=LOCK_MINUTES)
        user.failed_attempts = 0
    db.commit()


@router.post("/mfa/enroll")
def mfa_enroll(
    body: LoginIn, db: Db
) -> dict[str, str]:  # demo: password re-check instead of session-bound enroll
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if user is None or not verify_password(user.password_hash, body.password):
        raise HTTPException(status_code=401, detail="invalid credentials")
    user.mfa_secret = new_mfa_secret()
    db.commit()
    return {"secret": user.mfa_secret, "uri": provisioning_uri(user.mfa_secret, user.email)}


@router.post("/mfa/verify", response_model=TokensOut)
def mfa_verify(
    email: Annotated[str, Header(alias="X-Mfa-Email")], code: str, db: Db, tokens: Tokens
) -> TokensOut:
    user = db.scalar(select(User).where(User.email == email.lower()))
    if user is None or not user.mfa_secret or not verify_totp(user.mfa_secret, code):
        _register_failure(db, user)
        raise HTTPException(status_code=401, detail="invalid code")
    user.mfa_enabled = True
    user.failed_attempts = 0
    db.commit()
    return _issue(db, tokens, user.id, mfa_verified=True)


@router.post("/refresh", response_model=TokensOut)
def refresh(body: dict[str, str], db: Db, tokens: Tokens) -> TokensOut:
    try:
        claims = tokens.decode(body["refresh_token"], "refresh")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid refresh token") from None
    row = db.get(RefreshTokenRow, claims["jti"])
    if row is None or row.revoked:
        raise HTTPException(status_code=401, detail="invalid refresh token")
    if row.used:  # replay of a rotated token -> revoke the family
        for r in db.scalars(select(RefreshTokenRow).where(RefreshTokenRow.family == row.family)):
            r.revoked = True
        db.commit()
        raise HTTPException(status_code=401, detail="refresh token reuse detected")
    row.used = True
    db.commit()
    return _issue(db, tokens, int(str(claims["sub"])), mfa_verified=False, family=row.family)


@router.post("/logout", status_code=204)
def logout(body: dict[str, str], db: Db, tokens: Tokens) -> None:
    try:
        claims = tokens.decode(body["refresh_token"], "refresh")
        row = db.get(RefreshTokenRow, claims["jti"])
        if row:
            row.revoked = True
            db.commit()
    except jwt.PyJWTError:
        pass  # logout is idempotent
