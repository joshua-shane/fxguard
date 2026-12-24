"""End-to-end auth flow tests: register, login, lockout, MFA, refresh rotation."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app

PASSWORD = "correct-horse-battery-staple!"


@pytest.fixture()
def client(tmp_path) -> TestClient:
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{tmp_path / 'auth.db'}",
        jwt_secret="unit-test-secret-0123456789abcdef",
    )
    return TestClient(create_app(settings))


def register(client: TestClient, email: str = "user@example.com") -> None:
    r = client.post("/v1/auth/register", json={"email": email, "password": PASSWORD})
    assert r.status_code == 201


def login(client: TestClient, email: str = "user@example.com") -> dict:
    r = client.post("/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200
    return r.json()


def test_register_and_login_issue_tokens(client: TestClient) -> None:
    register(client)
    out = login(client)
    assert out["access_token"] and out["refresh_token"]
    claims = client.app.state.tokens.verify_access(out["access_token"])  # type: ignore[attr-defined]
    assert claims["typ"] == "access" and claims["mfa"] is False


def test_register_validation(client: TestClient) -> None:
    assert (
        client.post(
            "/v1/auth/register", json={"email": "not-an-email", "password": PASSWORD}
        ).status_code
        == 422
    )
    assert (
        client.post("/v1/auth/register", json={"email": "a@b.co", "password": "short1"}).status_code
        == 422
    )
    register(client)
    assert (
        client.post(
            "/v1/auth/register", json={"email": "user@example.com", "password": PASSWORD}
        ).status_code
        == 409
    )


def test_wrong_password_and_lockout(client: TestClient) -> None:
    register(client)
    for _ in range(5):
        r = client.post(
            "/v1/auth/login", json={"email": "user@example.com", "password": "wrong-password-123"}
        )
        assert r.status_code == 401
    # lockout engaged; correct password now gets 423
    r = client.post("/v1/auth/login", json={"email": "user@example.com", "password": PASSWORD})
    assert r.status_code == 423


def test_mfa_enroll_and_verify(client: TestClient) -> None:
    import pyotp

    register(client)
    enr = client.post("/v1/auth/login", json={"email": "user@example.com", "password": PASSWORD})
    assert "access_token" in enr.json()  # mfa not enabled yet
    secret = client.post(
        "/v1/auth/mfa/enroll", json={"email": "user@example.com", "password": PASSWORD}
    ).json()["secret"]
    bad = client.post(
        "/v1/auth/mfa/verify",
        params={"code": "000000"},
        headers={"X-Mfa-Email": "user@example.com"},
    )
    assert bad.status_code == 401
    code = pyotp.TOTP(secret).now()
    ok = client.post(
        "/v1/auth/mfa/verify", params={"code": code}, headers={"X-Mfa-Email": "user@example.com"}
    )
    assert ok.status_code == 200
    claims = client.app.state.tokens.verify_access(ok.json()["access_token"])  # type: ignore[attr-defined]
    assert claims["mfa"] is True
    # next login must demand the second factor
    out = login(client)
    assert out.get("mfa_required") is True


def test_refresh_rotation_and_reuse_detection(client: TestClient) -> None:
    register(client)
    first = login(client)
    second = client.post("/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert second.status_code == 200
    third = client.post("/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert third.status_code == 401  # replay of rotated token
    assert "reuse" in third.json()["detail"]
    # family revoked: even the fresh token from the rotation is dead
    dead = client.post("/v1/auth/refresh", json={"refresh_token": second.json()["refresh_token"]})
    assert dead.status_code == 401


def test_logout_revokes_refresh(client: TestClient) -> None:
    register(client)
    out = login(client)
    assert (
        client.post("/v1/auth/logout", json={"refresh_token": out["refresh_token"]}).status_code
        == 204
    )
    assert (
        client.post("/v1/auth/refresh", json={"refresh_token": out["refresh_token"]}).status_code
        == 401
    )


def test_expired_access_token_rejected(tmp_path) -> None:
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{tmp_path / 'exp.db'}",
        jwt_secret="unit-test-secret-0123456789abcdef",
        access_token_ttl_s=-1,
    )
    client = TestClient(create_app(settings))
    register(client)
    out = login(client)
    time.sleep(0)
    import jwt as pyjwt

    with pytest.raises(pyjwt.ExpiredSignatureError):
        client.app.state.tokens.verify_access(out["access_token"])  # type: ignore[attr-defined]
