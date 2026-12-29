"""AML/fraud rule engine (step 7) — pure, testable, explainable rules.

Rules implemented (classic typologies, thresholds configurable):
- structuring: several deposits just under the reporting threshold
- round_trip:  in -> near-equal out within 24h (layering probe)
- velocity:    too many transactions in a short window
- mule:        many distinct senders paying one account in a short window

Each fired rule yields an Alert with severity and a human-readable reason —
the same alerts feed the analyst dashboard (step 8) and SAR drafts.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

SEVERITY_SCORE = {"low": 0.25, "medium": 0.5, "high": 0.85}


@dataclass(frozen=True)
class Txn:
    """Minimal transaction view for rule evaluation."""

    ts: float
    amount: float
    direction: str  # "in" | "out"
    counterparty: str = ""


@dataclass(frozen=True)
class RuleAlert:
    rule: str
    severity: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RuleConfig:
    reporting_threshold: float = 10_000.0  # play-money analogue of a real limit
    struct_min_count: int = 3
    struct_window_s: float = 72 * 3600
    struct_band: float = 0.90  # amount >= 90% of threshold counts as "just under"
    round_trip_window_s: float = 24 * 3600
    round_trip_tolerance: float = 0.05  # |out - in| / in <= 5%
    velocity_max: int = 6
    velocity_window_s: float = 3600
    mule_min_senders: int = 5
    mule_window_s: float = 6 * 3600


def _ts(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    raise TypeError(f"unsupported timestamp {value!r}")


def to_txns(rows: list[dict[str, Any]]) -> list[Txn]:
    """Normalise raw dicts (ts/timestamp, amount, in/out, counterparty)."""
    out = []
    for r in rows:
        ts = r.get("ts", r.get("timestamp"))
        out.append(
            Txn(
                ts=_ts(ts),
                amount=float(r["amount"]),
                direction=str(r.get("direction", "in")).lower(),
                counterparty=str(r.get("counterparty", "")),
            )
        )
    return sorted(out, key=lambda t: t.ts)


def rule_structuring(txns: list[Txn], cfg: RuleConfig) -> list[RuleAlert]:
    ins = [t for t in txns if t.direction == "in"]
    band_lo = cfg.reporting_threshold * cfg.struct_band
    cluster: list[Txn] = []
    alerts: list[RuleAlert] = []
    for t in ins:
        if band_lo <= t.amount < cfg.reporting_threshold:
            if cluster and t.ts - cluster[0].ts > cfg.struct_window_s:
                cluster = []
            cluster.append(t)
            if len(cluster) >= cfg.struct_min_count:
                total = sum(x.amount for x in cluster)
                alerts.append(
                    RuleAlert(
                        "structuring",
                        "high",
                        f"{len(cluster)} deposits of {band_lo:.0f}-{cfg.reporting_threshold:.0f} "
                        f"within {cfg.struct_window_s / 3600:.0f}h (total {total:.0f})",
                    )
                )
                cluster = []
    return alerts


def rule_round_trip(txns: list[Txn], cfg: RuleConfig) -> list[RuleAlert]:
    alerts: list[RuleAlert] = []
    ins = [t for t in txns if t.direction == "in"]
    for tin in ins:
        for tout in txns:
            if tout.direction != "out" or not tin.ts < tout.ts <= tin.ts + cfg.round_trip_window_s:
                continue
            if (
                tin.amount
                and abs(tout.amount - tin.amount) / tin.amount <= cfg.round_trip_tolerance
            ):
                alerts.append(
                    RuleAlert(
                        "round_trip",
                        "medium",
                        f"in {tin.amount:.0f} -> out {tout.amount:.0f} within "
                        f"{cfg.round_trip_window_s / 3600:.0f}h (layering pattern)",
                    )
                )
    return alerts[:3]  # dedupe-ish cap; full history correlation belongs to the engine


def rule_velocity(txns: list[Txn], cfg: RuleConfig) -> list[RuleAlert]:
    if len(txns) < cfg.velocity_max:
        return []
    for i in range(len(txns) - cfg.velocity_max + 1):
        window = txns[i : i + cfg.velocity_max]
        if window[-1].ts - window[0].ts <= cfg.velocity_window_s:
            return [
                RuleAlert(
                    "velocity",
                    "medium",
                    f"{cfg.velocity_max} transactions within {cfg.velocity_window_s / 60:.0f} min",
                )
            ]
    return []


def rule_mule(txns: list[Txn], cfg: RuleConfig) -> list[RuleAlert]:
    ins = [t for t in txns if t.direction == "in" and t.counterparty]
    for i in range(len(ins)):
        senders = {
            ins[j].counterparty
            for j in range(i, len(ins))
            if ins[j].ts - ins[i].ts <= cfg.mule_window_s
        }
        if len(senders) >= cfg.mule_min_senders:
            return [
                RuleAlert(
                    "mule_inflow",
                    "high",
                    f"{len(senders)} distinct senders into one account within "
                    f"{cfg.mule_window_s / 3600:.0f}h",
                )
            ]
    return []


def evaluate(txns: list[Txn], cfg: RuleConfig = RuleConfig()) -> dict[str, Any]:
    """Run all rules; return alerts + aggregate risk score (max severity blend)."""
    alerts = (
        rule_structuring(txns, cfg)
        + rule_round_trip(txns, cfg)
        + rule_velocity(txns, cfg)
        + rule_mule(txns, cfg)
    )
    score = max((SEVERITY_SCORE[a.severity] for a in alerts), default=0.0)
    return {
        "risk_score": round(score, 2),
        "alerts": [a.to_dict() for a in alerts],
        "transaction_count": len(txns),
    }
