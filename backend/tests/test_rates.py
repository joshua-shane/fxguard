"""Rate service tests: outlier rejection, cache TTL, endpoint mapping."""

from __future__ import annotations

from decimal import Decimal

import fakeredis
import pytest

from app.services.rates import RateService, SimulatedSource, SourcesDisagree, cross_validate


def service(**over) -> RateService:
    sources = [SimulatedSource("feedA", seed=1), SimulatedSource("feedB", seed=2)]
    return RateService(fakeredis.FakeStrictRedis(decode_responses=True), sources, ttl_s=30, **over)


def test_clean_sources_agree() -> None:
    out = service().mid("USDEUR")
    assert out["pair"] == "USDEUR"
    mid = Decimal(str(out["mid"]))
    assert Decimal("0.85") < mid < Decimal("1.00")


def test_manipulated_feed_is_rejected() -> None:
    svc = service()
    svc.sources.append(SimulatedSource("evil", seed=3, bias_bps=800))  # +8% attack
    with pytest.raises(SourcesDisagree):
        svc.mid("USDINR", refresh=True)


def test_tight_threshold_rejects_even_small_deviation() -> None:
    with pytest.raises(SourcesDisagree):
        service(max_deviation_bps=1).mid("USDGBP", refresh=True)


def test_cache_serves_and_expires() -> None:
    svc = service()
    first = svc.mid("USDEUR")
    second = svc.mid("USDEUR")
    assert first == second  # served from cache, random walk frozen
    assert svc.redis.ttl("fx:rate:USDEUR") > 0
    svc.redis.delete("fx:rate:USDEUR")
    third = svc.mid("USDEUR")
    assert third["as_of"] >= first["as_of"]


def test_cross_validate_odd_sources_use_median() -> None:
    quotes = {"a": Decimal("1.00"), "b": Decimal("1.001"), "c": Decimal("1.002")}
    assert cross_validate(quotes, 50) == Decimal("1.00100000")


def test_rate_endpoints(client_app) -> None:
    r = client_app.get("/v1/rates/USD/EUR")
    assert r.status_code == 200 and "mid" in r.json()
    assert client_app.get("/v1/rates/USD/XXX").status_code == 422
    assert client_app.post("/v1/rates/usd/eur/refresh").status_code == 200


@pytest.fixture()
def client_app(tmp_path):
    from fastapi.testclient import TestClient

    from app.core.config import Settings
    from app.main import create_app

    settings = Settings(
        env="test",
        database_url=f"sqlite:///{tmp_path / 'rates.db'}",
        jwt_secret="unit-test-secret-0123456789abcdef",
    )
    return TestClient(create_app(settings))
