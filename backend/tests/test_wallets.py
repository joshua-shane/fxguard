"""Wallet + ledger tests: invariants, overdraft, idempotent replay, transfers."""

from __future__ import annotations

from decimal import Decimal

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.ledger import (
    InvalidAmount,
    Leg,
    UnbalancedJournal,
    money,
    post_journal,
)
from app.main import create_app
from app.models import Account


@pytest.fixture()
def client(tmp_path) -> TestClient:
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{tmp_path / 'wallet.db'}",
        jwt_secret="unit-test-secret-0123456789abcdef",
    )
    return TestClient(create_app(settings))


def auth(client: TestClient, email: str) -> dict:
    client.post("/v1/auth/register", json={"email": email, "password": "wallet-pass-12345"})
    r = client.post("/v1/auth/login", json={"email": email, "password": "wallet-pass-12345"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_money_rejects_float_and_nonpositive() -> None:
    assert money("10.555") == Decimal("10.55")  # ROUND_DOWN, no float drift
    assert money(10) == Decimal("10.00")
    with pytest.raises(InvalidAmount):
        money(10.5)  # type: ignore[arg-type]
    with pytest.raises(InvalidAmount):
        money("-3")


def test_unbalanced_journal_rejected(client: TestClient) -> None:
    headers = auth(client, "a@fx.test")
    client.post("/v1/wallets", json={"currency": "usd"}, headers=headers)
    db = client.app.state.session_factory()  # type: ignore[attr-defined]
    acct = db.query(Account).first()
    with pytest.raises(UnbalancedJournal):
        post_journal(db, [Leg(acct.id, "debit", Decimal("5.00"), "x")])
    db.close()


def test_deposit_balance_conservation_and_replay(client: TestClient) -> None:
    headers = auth(client, "b@fx.test")
    r = client.post(
        "/v1/wallets/USD/deposit",
        json={"amount": "100.00"},
        headers={**headers, "Idempotency-Key": "k1"},
    )
    assert r.status_code == 200 and r.json()["balance"] == "100.00"
    replay = client.post(
        "/v1/wallets/USD/deposit",
        json={"amount": "100.00"},
        headers={**headers, "Idempotency-Key": "k1"},
    )
    assert replay.json() == r.json()  # same journal, no double credit
    wallets = client.get("/v1/wallets", headers=headers).json()
    user_bal = Decimal(wallets[0]["balance"])
    # system float holds the mirror -99? check conservation: user + system == 0
    db = client.app.state.session_factory()  # type: ignore[attr-defined]
    total = db.query(Account).all()
    assert user_bal == Decimal("100.00")
    assert sum(a.balance for a in total) == Decimal(
        "0.00"
    )  # double-entry: money is copied, never created
    db.close()


def test_overdraft_blocked(client: TestClient) -> None:
    headers = auth(client, "c@fx.test")
    client.post("/v1/wallets", json={"currency": "EUR"}, headers=headers)
    client.post("/v1/wallets/EUR/deposit", json={"amount": "50"}, headers=headers)
    r = client.post("/v1/wallets/EUR/withdraw", json={"amount": "50.01"}, headers=headers)
    assert r.status_code == 422 and "insufficient" in r.json()["detail"]
    assert client.get("/v1/wallets", headers=headers).json()[0]["balance"] == "50.00"


def test_peer_transfer_atomic(client: TestClient) -> None:
    h1 = auth(client, "d1@fx.test")
    h2 = auth(client, "d2@fx.test")
    client.post("/v1/wallets/GBP/deposit", json={"amount": "80"}, headers=h1)
    r = client.post(
        "/v1/wallets/transfer",
        json={"amount": "30.25", "currency": "GBP", "recipient_email": "d2@fx.test"},
        headers=h1 | {"Idempotency-Key": "t1"},
    )
    assert r.status_code == 200 and r.json()["balance"] == "49.75"
    d2_bal = client.get("/v1/wallets", headers=h2).json()[0]["balance"]
    assert d2_bal == "30.25"


def test_wallet_requires_auth(client: TestClient) -> None:
    assert client.get("/v1/wallets").status_code == 401
    assert client.get("/v1/wallets", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_unsupported_currency(client: TestClient) -> None:
    headers = auth(client, "e@fx.test")
    assert client.post("/v1/wallets", json={"currency": "XXX"}, headers=headers).status_code == 422
