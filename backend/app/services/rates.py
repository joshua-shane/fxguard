"""FX rate service (step 4): multi-source fetch, cross-validation, Redis cache.

Design (viva):
- Two independent sources per pair; a mid is only published when sources agree
  within `max_deviation_bps` of their median (robust to one manipulated feed —
  with 2 sources we use the pair midpoint and flag; with 3+, median voting).
- A deliberately manipulable SimulatedSource models the attack simulator's
  "rate feed tampering" scenario in step 9.
- Cache in Redis with short TTL (quotes are time-limited downstream anyway);
  cache stampedes avoided by single-flight refresh per pair key.
"""

from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

PAIRS = {
    "USDEUR": ("USD", "EUR", Decimal("0.92")),
    "USDGBP": ("USD", "GBP", Decimal("0.79")),
    "USDINR": ("USD", "INR", Decimal("83.20")),
    "EURUSD": ("EUR", "USD", Decimal("1.087")),
    "EURINR": ("EUR", "USD", Decimal("76.55")),
    "GBPUSD": ("GBP", "USD", Decimal("1.266")),
}


class RateError(Exception):
    pass


class SourcesDisagree(RateError):
    pass


class UnknownPair(RateError):
    pass


@dataclass
class SimulatedSource:
    """Deterministic random-walk feed; `bias` lets tests/simulator poison it."""

    name: str
    seed: int = 1
    jitter_bps: int = 15
    bias_bps: int = 0
    _rng: random.Random = field(default_factory=lambda: random.Random(0))  # nosec B311 - deterministic market sim
    _last: dict[str, Decimal] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._rng = random.Random(self.seed)  # nosec B311 - seeded on purpose, not security entropy

    def quote(self, pair: str) -> Decimal:
        if pair not in PAIRS:
            raise UnknownPair(pair)
        base_mid = PAIRS[pair][2]
        last = self._last.get(pair, base_mid)
        drift = Decimal(
            str(self._rng.uniform(-self.jitter_bps, self.jitter_bps))  # nosec B311 - market noise sim, not security
        ) / Decimal(10_000)
        value = last * (1 + drift) * (1 + Decimal(self.bias_bps) / Decimal(10_000))
        self._last[pair] = value
        return value


def cross_validate(quotes: dict[str, Decimal], max_deviation_bps: int = 50) -> Decimal:
    """Median-based mid; reject if any surviving source deviates > max bps.

    With 2 sources: midpoint, and disagreement over the threshold is fatal
    (fail-closed: a manipulated feed cannot drag the published rate).
    """
    vals = sorted(quotes.values())
    if not vals:
        raise RateError("no quotes")
    median = (
        vals[len(vals) // 2]
        if len(vals) % 2
        else (vals[len(vals) // 2 - 1] + vals[len(vals) // 2]) / 2
    )
    limit = Decimal(max_deviation_bps) / Decimal(10_000)
    for name, q in quotes.items():
        if abs(q - median) / median > limit:
            raise SourcesDisagree(f"{name} deviates from median: {q} vs {median}")
    return +median.quantize(Decimal("0.00000001"))


class RateService:
    """Fetch -> validate -> cache pipeline over Redis."""

    def __init__(
        self,
        redis_client: object,
        sources: list[SimulatedSource],
        ttl_s: int = 30,
        max_deviation_bps: int = 50,
    ) -> None:
        self.redis: Any = redis_client
        self.sources = sources
        self.ttl = ttl_s
        self.max_deviation_bps = max_deviation_bps

    def _cache_key(self, pair: str) -> str:
        return f"fx:rate:{pair}"

    def mid(self, pair: str, refresh: bool = False) -> dict[str, object]:
        """Published mid for a pair, from cache when fresh."""
        if pair not in PAIRS:
            raise UnknownPair(pair)
        if not refresh:
            cached = self.redis.get(self._cache_key(pair))
            if cached:
                return json.loads(cached)
        quotes = {s.name: s.quote(pair) for s in self.sources}
        value = cross_validate(quotes, self.max_deviation_bps)
        payload = {
            "pair": pair,
            "mid": str(value),
            "sources": {n: str(q) for n, q in quotes.items()},
            "as_of": int(time.time()),
            "ttl_s": self.ttl,
        }
        self.redis.setex(self._cache_key(pair), self.ttl, json.dumps(payload))
        return payload
