"""Sanctions screening with fuzzy name matching (step 7).

The bundled list is FAKE demo names (clearly synthetic — no real sanctions
data ships with this project). Screening normalises names, then scores
candidate matches with token Jaccard overlap + difflib ratio, so "Ivan Q.
Dragovic" catches "Ivan Dragovich". Replace the list with an OFAC/UN feed in
production; the scoring layer is unchanged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any

STOP_TOKENS = {"mr", "mrs", "ms", "dr", "company", "co", "ltd", "llc", "trading"}

# Synthetic demo watchlist for tests/viva only — NOT real sanctions data.
DEMO_WATCHLIST = [
    "Ivan Dragovich",
    "Fatima Al-Rashid",
    "Kwame Nkemoi",
    "Hans Gruber Holdings",
    "Priya Nandakumar",
]


def normalise(name: str) -> str:
    cleaned = re.sub(r"[^a-z\s]", " ", name.lower())
    tokens = [t for t in cleaned.split() if t and t not in STOP_TOKENS]
    return " ".join(sorted(tokens))


def _token_containment(a_tokens: set[str], b_tokens: set[str]) -> float:
    """Fraction of a's tokens with a fuzzy counterpart in b (typo-tolerant)."""
    if not a_tokens:
        return 0.0
    hits = 0
    for ta in a_tokens:
        if any(
            ta == tb or (len(ta) > 2 and SequenceMatcher(None, ta, tb).ratio() >= 0.85)
            for tb in b_tokens
        ):
            hits += 1
    return hits / len(a_tokens)


def similarity(a: str, b: str) -> float:
    """Max directional token-containment blended with char ratio.

    Robust to token order, middle initials and single-letter typos — the
    failure modes that matter for sanctions lists.
    """
    ta, tb = set(normalise(a).split()), set(normalise(b).split())
    if not ta or not tb:
        return 0.0
    containment = max(_token_containment(ta, tb), _token_containment(tb, ta))
    ratio = SequenceMatcher(None, normalise(a), normalise(b)).ratio()
    return 0.75 * containment + 0.25 * ratio


@dataclass(frozen=True)
class ScreeningHit:
    query: str
    matched: str
    score: float
    threshold: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "matched": self.matched,
            "score": self.score,
            "threshold": self.threshold,
        }


def screen(
    name: str, watchlist: list[str] | None = None, threshold: float = 0.72
) -> list[ScreeningHit]:
    """All watchlist entries at or above the similarity threshold, best first."""
    wl = watchlist or DEMO_WATCHLIST
    scored = [(entry, similarity(name, entry)) for entry in wl]
    hits = [
        ScreeningHit(name, entry, round(s, 3), threshold) for entry, s in scored if s >= threshold
    ]
    return sorted(hits, key=lambda h: -h.score)
