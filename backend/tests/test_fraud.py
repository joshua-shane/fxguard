"""Step 7 tests: AML rules, anomaly model, sanctions screening, fraud API."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.services.anomaly import AnomalyModel, synthetic_profiles, train_default
from app.services.fraud_rules import RuleConfig, evaluate, to_txns
from app.services.sanctions import DEMO_WATCHLIST, screen, similarity


def txns(amounts_dirs, start=1_770_000_000.0, step=60.0, counterparties=None):
    rows = []
    for i, (a, d) in enumerate(amounts_dirs):
        cp = counterparties[i] if counterparties else ""
        rows.append({"ts": start + i * step, "amount": a, "direction": d, "counterparty": cp})
    return to_txns(rows)


def test_structuring_fires() -> None:
    t = txns([(9_500, "in"), (9_600, "in"), (9_400, "in")])
    out = evaluate(t)
    assert any(a["rule"] == "structuring" for a in out["alerts"])
    assert out["risk_score"] >= 0.85


def test_clean_activity_no_alerts() -> None:
    t = txns([(120, "in"), (80, "out"), (200, "in")])
    assert evaluate(t)["alerts"] == []
    assert evaluate(t)["risk_score"] == 0.0


def test_round_trip_fires() -> None:
    t = txns([(5_000, "in"), (4_950, "out")])
    assert any(a["rule"] == "round_trip" for a in evaluate(t)["alerts"])


def test_velocity_fires() -> None:
    t = txns([(50, "out")] * 7, step=30.0)
    assert any(a["rule"] == "velocity" for a in evaluate(t)["alerts"])


def test_mule_fires() -> None:
    cps = [f"sender{i}" for i in range(6)]
    t = txns([(800, "in")] * 6, counterparties=cps)
    assert any(a["rule"] == "mule_inflow" for a in evaluate(t)["alerts"])


def test_thresholds_configurable() -> None:
    cfg = RuleConfig(struct_min_count=2, struct_band=0.8)
    t = txns([(8_500, "in"), (8_600, "in")])
    assert any(a["rule"] == "structuring" for a in evaluate(t, cfg)["alerts"])


def test_anomaly_model_separates_synthetic_populations() -> None:
    X, y = synthetic_profiles()
    model = AnomalyModel().fit(X)
    normals = [model.score_from_matrix(X[i]) for i in range(0, 800, 40)]
    anomalies = [model.score_from_matrix(X[i]) for i in range(800, 860, 5)]
    assert max(normals) < min(anomalies)  # clean separation on train data


def test_train_default_auc() -> None:
    model, metrics = train_default()
    assert metrics["auc"] > 0.95


def test_profile_scoring_pipeline() -> None:
    from app.services.anomaly import profile_from_txns

    wild = txns([(90_000, "in")] * 25, step=120.0, counterparties=[f"c{i}" for i in range(25)])
    calm = txns([(60, "in"), (45, "out"), (90, "in")])
    model = AnomalyModel().fit(synthetic_profiles()[0])
    assert (
        model.score(profile_from_txns(wild))["anomaly_score"]
        > model.score(profile_from_txns(calm))["anomaly_score"]
    )


def test_sanctions_fuzzy_matching() -> None:
    assert similarity("Ivan Dragovich", "ivan  dragovich") > 0.9
    hits = screen("Ivan Q. Dragovic")
    assert hits and hits[0].matched == "Ivan Dragovich"
    assert screen("Gandalf Grey") == []  # clean name passes


def test_watchlist_is_synthetic() -> None:
    assert len(DEMO_WATCHLIST) == 5  # demo names only, never real sanctions data


@pytest.fixture()
def client(tmp_path) -> TestClient:
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{tmp_path / 'fraud.db'}",
        jwt_secret="unit-test-secret-0123456789abcdef",
    )
    return TestClient(create_app(settings))


def auth(client: TestClient, email: str) -> dict:
    client.post("/v1/auth/register", json={"email": email, "password": "fraud-pass-12345"})
    r = client.post("/v1/auth/login", json={"email": email, "password": "fraud-pass-12345"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_fraud_evaluate_endpoint(client: TestClient) -> None:
    headers = auth(client, "f1@fx.test")
    body = {
        "transactions": [
            {"ts": 1_770_000_000 + i * 60, "amount": 9_500 + i, "direction": "in"} for i in range(3)
        ],
        "counterparty_name": "Fatima Al-Rashidd",
    }
    r = client.post("/v1/fraud/evaluate", json=body, headers=headers)
    assert r.status_code == 200
    out = r.json()
    assert out["risk_score"] >= 0.85
    rules = {a["rule"] for a in out["alerts"]}
    assert "structuring" in rules and "sanctions_match" in rules


def test_fraud_alerts_persisted(client: TestClient) -> None:
    headers = auth(client, "f2@fx.test")
    body = {"transactions": [{"ts": 1_770_000_000, "amount": 9_700, "direction": "in"}] * 3}
    client.post("/v1/fraud/evaluate", json=body, headers=headers)
    alerts = client.get("/v1/fraud/alerts", headers=headers).json()
    assert any(a["rule"] == "structuring" for a in alerts)


def test_evaluate_requires_auth(client: TestClient) -> None:
    r = client.post("/v1/fraud/evaluate", json={"transactions": [{"ts": 1, "amount": 5}]})
    assert r.status_code == 401


def test_sar_draft_and_resolve(client: TestClient) -> None:
    headers = auth(client, "f3@fx.test")
    body = {
        "transactions": [
            {"ts": 1_770_000_000 + i * 60, "amount": 9_600, "direction": "in"} for i in range(3)
        ]
    }
    client.post("/v1/fraud/evaluate", json=body, headers=headers)
    alerts = client.get("/v1/fraud/alerts", headers=headers).json()
    assert alerts
    sar = client.get(f"/v1/fraud/alerts/{alerts[0]['id']}/sar", headers=headers)
    assert sar.status_code == 200
    draft = sar.json()["sar_draft"]
    assert "SUSPICIOUS ACTIVITY REPORT" in draft and "DRAFT ONLY" in draft
    assert "STRUCTURING" in draft

    resolved = client.post(f"/v1/fraud/alerts/{alerts[0]['id']}/resolve", headers=headers)
    assert resolved.status_code == 200 and resolved.json()["resolved"] is True
    remaining = [a["id"] for a in client.get("/v1/fraud/alerts", headers=headers).json()]
    assert alerts[0]["id"] not in remaining


def test_sar_unknown_alert(client: TestClient) -> None:
    headers = auth(client, "f4@fx.test")
    assert client.get("/v1/fraud/alerts/99999/sar", headers=headers).status_code == 404


def test_sar_template_pure() -> None:
    from app.services.sar import draft_sar

    assert draft_sar([]) == "No suspicious activity identified for this account."
    text = draft_sar(
        [
            {"rule": "mule_inflow", "severity": "high", "score": 0.9, "detail": "6 senders"},
            {"rule": "mule_inflow", "severity": "high", "score": 0.8, "detail": "7 senders"},
        ],
        account_ref="acct-7",
    )
    assert "acct-7" in text and text.count("MULE_INFLOW") == 1  # grouped by typology
