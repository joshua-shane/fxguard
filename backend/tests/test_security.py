"""Step 6 tests: audit chain integrity, tamper detection, signing & replay."""

from __future__ import annotations

import json
import time

from fastapi.testclient import TestClient

from app.core.audit import entry_hash, verify_chain
from app.core.config import Settings
from app.core.signing import compute_signature
from app.main import create_app
from app.models import AuditEntry


def make_client(tmp_path, signing: str = "") -> TestClient:
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{tmp_path / 'sec.db'}",
        jwt_secret="unit-test-secret-0123456789abcdef",
        signing_secret=signing,
    )
    return TestClient(create_app(settings))


def auth_headers(client: TestClient, email: str) -> dict:
    client.post("/v1/auth/register", json={"email": email, "password": "hardening-pass-123"})
    r = client.post("/v1/auth/login", json={"email": email, "password": "hardening-pass-123"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def sign(secret: str, path: str, body: bytes, ts: float | None = None, nonce: str = "n1") -> dict:
    t = str(ts if ts is not None else time.time())
    return {
        "X-Timestamp": t,
        "X-Nonce": nonce,
        "X-Signature": compute_signature(secret, t, nonce, path, body),
    }


def test_chain_records_and_verifies(tmp_path) -> None:
    client = make_client(tmp_path)
    auth_headers(client, "s1@fx.test")
    db = client.app.state.session_factory()  # type: ignore[attr-defined]
    result = verify_chain(db)
    assert result["intact"] is True and result["length"] >= 1  # register event recorded
    db.close()


def test_chain_detects_payload_tamper(tmp_path) -> None:
    client = make_client(tmp_path)
    auth_headers(client, "s2@fx.test")
    db = client.app.state.session_factory()  # type: ignore[attr-defined]
    row = db.query(AuditEntry).order_by(AuditEntry.seq).first()
    payload = dict(row.payload)
    payload["user_id"] = 999  # attacker rewrites history
    row.payload = payload  # hash intentionally not recomputed
    db.commit()
    result = verify_chain(db)
    assert result["intact"] is False and result["at_seq"] == row.seq
    db.close()


def test_chain_detects_deletion(tmp_path) -> None:
    client = make_client(tmp_path)
    auth_headers(client, "s3@fx.test")
    auth_headers(client, "s4@fx.test")
    db = client.app.state.session_factory()  # type: ignore[attr-defined]
    assert verify_chain(db)["intact"] is True
    db.query(AuditEntry).filter_by(seq=1).delete()
    db.commit()
    result = verify_chain(db)
    assert result["intact"] is False and result["reason"] == "sequence gap/deletion"
    db.close()


def test_entry_hash_is_deterministic() -> None:
    payload = {"b": 2, "a": 1}
    assert entry_hash(1, "0" * 64, payload) == entry_hash(1, "0" * 64, {"a": 1, "b": 2})


def test_unsigned_money_request_rejected(tmp_path) -> None:
    secret = "signing-secret-0123456789abcdef"
    client = make_client(tmp_path, signing=secret)
    headers = auth_headers(client, "s5@fx.test")
    body = json.dumps({"amount": "100"}).encode()
    r = client.post(
        "/v1/wallets/USD/deposit",
        content=body,
        headers={**headers, "Content-Type": "application/json"},
    )
    assert r.status_code == 401 and "signed" in r.json()["detail"]


def test_signed_request_passes_and_replay_blocked(tmp_path) -> None:
    secret = "signing-secret-0123456789abcdef"
    client = make_client(tmp_path, signing=secret)
    headers = auth_headers(client, "s6@fx.test")
    body = json.dumps({"amount": "100"}).encode()
    h = {
        **headers,
        "Content-Type": "application/json",
        **sign(secret, "/v1/wallets/USD/deposit", body),
    }
    ok = client.post("/v1/wallets/USD/deposit", content=body, headers=h)
    assert ok.status_code == 200
    replay = client.post("/v1/wallets/USD/deposit", content=body, headers=h)
    assert replay.status_code == 401 and "replay" in replay.json()["detail"]


def test_tampered_body_and_stale_timestamp_rejected(tmp_path) -> None:
    secret = "signing-secret-0123456789abcdef"
    client = make_client(tmp_path, signing=secret)
    headers = auth_headers(client, "s7@fx.test")
    body = json.dumps({"amount": "100"}).encode()

    h = {
        **headers,
        "Content-Type": "application/json",
        **sign(secret, "/v1/wallets/USD/deposit", body, nonce="n-a"),
    }
    tampered = client.post(
        "/v1/wallets/USD/deposit", content=body.replace(b"100", b"999"), headers=h
    )
    assert tampered.status_code == 401 and "signature" in tampered.json()["detail"]

    stale = {
        **headers,
        "Content-Type": "application/json",
        **sign(secret, "/v1/wallets/USD/deposit", body, ts=time.time() - 3600, nonce="n-b"),
    }
    assert client.post("/v1/wallets/USD/deposit", content=body, headers=stale).status_code == 401


def test_read_endpoints_do_not_require_signature(tmp_path) -> None:
    secret = "signing-secret-0123456789abcdef"
    client = make_client(tmp_path, signing=secret)
    headers = auth_headers(client, "s8@fx.test")
    assert client.get("/v1/wallets", headers=headers).status_code == 200
    assert client.get("/v1/audit/verify", headers=headers).json()["intact"] is True
