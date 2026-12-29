"""Unsupervised transaction anomaly model (step 7).

IsolationForest over a small engineered feature vector per account-day:
amount stats, cadence, counterparty diversity, night share. Trained on
synthetic profiles (normal + planted anomalies) so the project ships a real,
retrainable model without any customer data.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest


@dataclass(frozen=True)
class AccountProfile:
    """Aggregated behaviour features for one account over a window."""

    mean_amount: float
    max_amount: float
    txn_count: int
    distinct_counterparties: int
    night_share: float  # fraction of txns between 00:00-05:00
    in_share: float  # fraction incoming

    def vector(self) -> list[float]:
        return [
            np.log1p(self.mean_amount),
            np.log1p(self.max_amount),
            float(self.txn_count),
            float(self.distinct_counterparties),
            self.night_share,
            self.in_share,
        ]

    @property
    def features(self) -> list[str]:
        return [
            "log_mean_amount",
            "log_max_amount",
            "txn_count",
            "distinct_counterparties",
            "night_share",
            "in_share",
        ]


FEATURES = [
    "log_mean_amount",
    "log_max_amount",
    "txn_count",
    "distinct_counterparties",
    "night_share",
    "in_share",
]


def synthetic_profiles(n_normal: int = 800, n_anomaly: int = 60, seed: int = 42):
    """Deterministic normal + anomalous account profiles for training/demo."""
    rng = np.random.default_rng(seed)
    normal = np.column_stack(
        [
            rng.uniform(2, 6, n_normal),  # log mean amount
            rng.uniform(3, 7, n_normal),  # log max amount
            rng.integers(2, 15, n_normal),  # txn count
            rng.integers(1, 8, n_normal),  # counterparties
            rng.uniform(0.0, 0.25, n_normal),  # night share
            rng.uniform(0.3, 0.7, n_normal),  # in share
        ]
    )
    anomaly = np.column_stack(
        [
            rng.uniform(7.5, 10, n_anomaly),  # huge amounts
            rng.uniform(9, 12, n_anomaly),
            rng.integers(20, 60, n_anomaly),  # high volume
            rng.integers(15, 40, n_anomaly),  # many counterparties
            rng.uniform(0.6, 1.0, n_anomaly),  # mostly night
            np.clip(rng.uniform(0.85, 1.0, n_anomaly), 0, 1),  # almost all inflow
        ]
    )
    X = np.vstack([normal, anomaly])
    y = np.r_[np.zeros(n_normal, dtype=int), np.ones(n_anomaly, dtype=int)]
    return X, y


class AnomalyModel:
    """Thin wrapper so save/load and scoring stay one API."""

    def __init__(self, model: IsolationForest | None = None) -> None:
        self.model = model or IsolationForest(n_estimators=200, contamination=0.07, random_state=42)

    def fit(self, X: np.ndarray) -> AnomalyModel:
        self.model.fit(X)
        return self

    def _norm(self, raw: float) -> float:
        return float(1.0 / (1.0 + np.exp(raw * 2)))

    def score_from_matrix(self, row: np.ndarray) -> float:
        """Normalised anomaly score for a raw feature row."""
        return self._norm(float(self.model.score_samples(np.asarray([row], dtype=float))[0]))

    def score(self, profile: AccountProfile) -> dict[str, Any]:
        """Anomaly score in [0,1] (higher = more anomalous) + boolean flag."""
        norm = self.score_from_matrix(np.asarray(profile.vector(), dtype=float))
        return {"anomaly_score": round(norm, 3), "anomalous": norm > 0.6}

    def save(self, path: str | Path) -> None:
        joblib.dump(self.model, str(path))

    @classmethod
    def load(cls, path: str | Path) -> AnomalyModel:
        return cls(joblib.load(str(path)))


def train_default(dest: str | Path = "backend/models") -> tuple[AnomalyModel, dict[str, float]]:
    """Train on synthetic profiles; return model + quick quality metrics."""
    from sklearn.metrics import roc_auc_score

    X, y = synthetic_profiles()
    model = AnomalyModel().fit(X)
    scores = np.asarray([model.score_from_matrix(X[i]) for i in range(len(X))])
    auc = float(roc_auc_score(y, scores))
    return model, {"auc": round(auc, 4), "train_rows": float(len(X))}


def profile_from_txns(txns: list) -> AccountProfile:
    """Build a behavioural profile from fraud_rules.Txn objects."""
    from datetime import datetime

    if not txns:
        return AccountProfile(0, 0, 0, 0, 0.0, 0.0)
    amounts = [t.amount for t in txns]
    nights = sum(1 for t in txns if datetime.fromtimestamp(t.ts, tz=UTC).hour < 5)
    senders = {t.counterparty for t in txns if t.direction == "in" and t.counterparty}
    ins = sum(1 for t in txns if t.direction == "in")
    return AccountProfile(
        mean_amount=sum(amounts) / len(amounts),
        max_amount=max(amounts),
        txn_count=len(txns),
        distinct_counterparties=len(senders),
        night_share=nights / len(txns),
        in_share=ins / len(txns),
    )
