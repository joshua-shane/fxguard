"""Quote + conversion tests: pricing math, expiry, replay, conservation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import Settings
from app.main import create_app
from app.models import Account, Quote


@pytest.fixture()
def client(tmp_path) -> TestClient:
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{tmp_path / 'quote.db'}",
        jwt_secret="unit-test-secret-0123456789abcdef",
    )
    return TestClient(create_app(settings))


def funded(client: TestClient, email: str, ccy: str, amount: str) -> dict:
    client.post("/v1/auth/register", json={"email": email, "password": "quotes-pass-12345"})
    r = client.post("/v1/auth/login", json={"email": email, "password": "quotes-pass-12345"})
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
    client.post(f"/v1/wallets/{ccy}/deposit", json={"amount": amount}, headers=headers)
    return headers


def test_quote_pricing_fields(client: TestClient) -> None:
    headers = funded(client, "q1@fx.test", "USD", "1000")
    r = client.post(
        "/v1/quotes",
        json={"from_currency": "USD", "to_currency": "EUR", "amount": "500"},
        headers=headers,
    )
    assert r.status_code == 201
    q = r.json()
    rate = Decimal(q["rate"])
    assert rate > 0.9  # EUR/USD mid ~0.92 with spread, never below mid for customer buy
    assert Decimal(q["fee"]) >= Decimal("1.00")
    assert Decimal(q["to_amount"]) == (
        (Decimal(q["from_amount"]) - Decimal(q["fee"])) * rate
    ).quantize(Decimal("0.01"))
    assert q["status"] == "open"


def test_convert_moves_funds_and_consumes(client: TestClient) -> None:
    headers = funded(client, "q2@fx.test", "USD", "1000")
    q = client.post(
        "/v1/quotes",
        json={"from_currency": "USD", "to_currency": "EUR", "amount": "200"},
        headers=headers,
    ).json()
    r = client.post(f"/v1/quotes/{q['quote_id']}/convert", headers=headers)
    assert r.status_code == 200 and r.json()["status"] == "consumed"
    wallets = {
        w["currency"]: Decimal(w["balance"])
        for w in client.get("/v1/wallets", headers=headers).json()
    }
    assert wallets["USD"] == Decimal("800.00")
    assert wallets["EUR"] == Decimal(q["to_amount"])
    # replay of the same quote -> 409
    assert client.post(f"/v1/quotes/{q['quote_id']}/convert", headers=headers).status_code == 409


def test_expired_quote_rejected(client: TestClient) -> None:
    headers = funded(client, "q3@fx.test", "USD", "500")
    q = client.post(
        "/v1/quotes",
        json={"from_currency": "USD", "to_currency": "EUR", "amount": "100"},
        headers=headers,
    ).json()
    db = client.app.state.session_factory()  # type: ignore[attr-defined]
    row = db.get(Quote, q["quote_id"])
    row.expires_at = datetime.now(UTC) - timedelta(seconds=5)
    db.commit()
    db.close()
    r = client.post(f"/v1/quotes/{q['quote_id']}/convert", headers=headers)
    assert r.status_code == 410


def test_overdraft_conversion_blocked(client: TestClient) -> None:
    headers = funded(client, "q4@fx.test", "USD", "50")
    q = client.post(
        "/v1/quotes",
        json={"from_currency": "USD", "to_currency": "EUR", "amount": "40"},
        headers=headers,
    ).json()
    db = client.app.state.session_factory()  # type: ignore[attr-defined]
    acct = db.scalar(select(Account).where(Account.user_id == 1, Account.currency == "USD"))
    acct.balance = Decimal("10.00")  # drain funds after quoting
    db.commit()
    db.close()
    r = client.post(f"/v1/quotes/{q['quote_id']}/convert", headers=headers)
    assert r.status_code == 422  # ledger refuses: insufficient funds


def test_conservation_after_conversion(client: TestClient) -> None:
    headers = funded(client, "q5@fx.test", "USD", "1000")
    q = client.post(
        "/v1/quotes",
        json={"from_currency": "USD", "to_currency": "EUR", "amount": "300"},
        headers=headers,
    ).json()
    client.post(f"/v1/quotes/{q['quote_id']}/convert", headers=headers)
    db = client.app.state.session_factory()  # type: ignore[attr-defined]
    usd_total = sum(a.balance for a in db.query(Account).filter_by(currency="USD").all())
    eur_total = sum(a.balance for a in db.query(Account).filter_by(currency="EUR").all())
    assert usd_total == Decimal("0.00")  # money moved, never created
    assert eur_total == Decimal("0.00")  # house position mirrors the payout exactly
    db.close()


def test_quote_requires_wallet(client: TestClient) -> None:
    headers = funded(client, "q6@fx.test", "USD", "100")
    r = client.post(
        "/v1/quotes",
        json={"from_currency": "JPY", "to_currency": "EUR", "amount": "100"},
        headers=headers,
    )
    assert r.status_code == 404
