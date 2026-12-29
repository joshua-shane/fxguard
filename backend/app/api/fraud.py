"""Fraud/AML endpoints (step 7).

POST /v1/fraud/evaluate — runs rules + anomaly model + sanctions screening for
a submitted transaction history; persists fired alerts for the analyst queue.
GET  /v1/fraud/alerts   — unresolved alerts, newest first.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.auth import get_db
from app.api.wallets import current_user
from app.models import FraudAlert
from app.services.anomaly import AnomalyModel, train_default
from app.services.fraud_rules import evaluate, to_txns
from app.services.sanctions import screen

router = APIRouter(prefix="/v1/fraud", tags=["fraud"])

Db = Annotated[Session, Depends(get_db)]
Uid = Annotated[int, Depends(current_user)]

_MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "iforest_anomaly.joblib"


def get_anomaly(request: Request) -> AnomalyModel:
    cached = getattr(request.app.state, "anomaly_model", None)
    if cached is not None:
        return cached  # type: ignore[no-any-return]
    if _MODEL_PATH.exists():
        model = AnomalyModel.load(_MODEL_PATH)
    else:
        model, _ = train_default()
        _MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        model.save(_MODEL_PATH)
    request.app.state.anomaly_model = model
    return model


class TxnIn(BaseModel):
    ts: float | str
    amount: float = Field(gt=0)
    direction: str = Field(default="in", pattern="^(in|out)$")
    counterparty: str = Field(default="", max_length=120)


class EvaluateIn(BaseModel):
    transactions: list[TxnIn] = Field(min_length=1, max_length=500)
    counterparty_name: str | None = Field(default=None, max_length=160)


@router.post("/evaluate")
def evaluate_transactions(body: EvaluateIn, db: Db, uid: Uid, request: Request) -> dict[str, Any]:
    txns = to_txns([t.model_dump() for t in body.transactions])
    rules = evaluate(txns)
    model = get_anomaly(request)
    from app.services.anomaly import profile_from_txns

    anomaly = model.score(profile_from_txns(txns))
    sanctions = (
        [h.to_dict() for h in screen(body.counterparty_name)] if body.counterparty_name else []
    )

    risk = max(
        rules["risk_score"], 0.8 if anomaly["anomalous"] else 0.0, 0.95 if sanctions else 0.0
    )
    fired = list(rules["alerts"])
    if anomaly["anomalous"]:
        fired.append(
            {
                "rule": "anomaly_model",
                "severity": "high",
                "detail": f"account behaviour score {anomaly['anomaly_score']}",
            }
        )
    for hit in sanctions:
        fired.append(
            {
                "rule": "sanctions_match",
                "severity": "high",
                "detail": f"{hit['query']} ~ {hit['matched']} ({hit['score']})",
            }
        )

    for alert in fired:
        db.add(
            FraudAlert(
                user_id=uid,
                rule=alert["rule"],
                severity=alert["severity"],
                score=risk,
                detail=alert["detail"],
            )
        )
    if fired:
        from app.core.audit import append_event

        append_event(db, "fraud.alerts", {"user_id": uid, "count": len(fired), "risk": risk})
    db.commit()
    return {
        "risk_score": round(risk, 2),
        "alerts": fired,
        "anomaly": anomaly,
        "sanctions": sanctions,
    }


@router.get("/alerts")
def list_alerts(db: Db, _uid: Uid, limit: int = 50) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(FraudAlert)
        .where(FraudAlert.resolved.is_(False))
        .order_by(FraudAlert.created_at.desc())
        .limit(min(limit, 200))
    ).all()
    return [
        {
            "id": r.id,
            "rule": r.rule,
            "severity": r.severity,
            "score": r.score,
            "detail": r.detail,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/alerts/{alert_id}/sar")
def alert_sar(alert_id: int, db: Db, _uid: Uid) -> dict[str, str]:
    """Auto-draft a SAR narrative from all alerts on the same account."""
    from app.services.sar import draft_sar

    target = db.get(FraudAlert, alert_id)
    if target is None:
        raise HTTPException(status_code=404, detail="unknown alert")
    rows = db.scalars(
        select(FraudAlert)
        .where(FraudAlert.user_id == target.user_id)
        .order_by(FraudAlert.created_at)
    ).all()
    payload = [
        {"rule": r.rule, "severity": r.severity, "score": r.score, "detail": r.detail} for r in rows
    ]
    return {"sar_draft": draft_sar(payload, account_ref=str(target.user_id))}


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int, db: Db, _uid: Uid) -> dict[str, Any]:
    from app.core.audit import append_event

    row = db.get(FraudAlert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="unknown alert")
    row.resolved = True
    append_event(db, "fraud.alert_resolved", {"alert_id": alert_id, "rule": row.rule})
    db.commit()
    return {"id": alert_id, "resolved": True}
