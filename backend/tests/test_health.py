"""Smoke tests: app boots, health works, security headers present."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def client(tmp_path=None) -> TestClient:
    return TestClient(
        create_app(Settings(env="test", jwt_secret="test-secret-0123456789abcdef0123456789abcdef"))
    )


def test_health() -> None:
    r = client().get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "service": "fxguard-api", "env": "test"}


def test_security_headers() -> None:
    h = client().get("/health").headers
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in h["Content-Security-Policy"]
