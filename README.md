# FXGuard

Secure currency exchange (final-year project): multi-currency wallets on a
double-entry ledger, cross-validated FX rates, and a fraud/AML engine —
hardened per OWASP ASVS with a STRIDE threat model and hash-chained audit log.

> Synthetic data and play money only. No real financial infrastructure.

## Stack

Python 3.11 · FastAPI · PostgreSQL · Redis · scikit-learn · React + TypeScript ·
Docker Compose · GitHub Actions (pytest, bandit, pip-audit, vitest)

## Roadmap (one demoable step each)

| Step | Deliverable | Status |
|---|---|---|
| 1 | Scaffold, compose, CI (tests + bandit + dep audit) | done |
| 2 | Argon2 auth, JWT, TOTP MFA | planned |
| 3 | Multi-currency wallets, double-entry ledger (Decimal, idempotency) | planned |
| 4 | Rate service: multi-source cross-validation, outlier rejection, Redis cache | planned |
| 5 | Quote & convert: time-limited quotes, atomic conversions, row locking | planned |
| 6 | Hardening: request signing, replay protection, hash-chained audit, STRIDE | planned |
| 7 | Fraud/AML: structuring/velocity/mule rules, ML anomaly model, sanctions screening | planned |
| 8 | Analyst dashboard: alerts, explanations, SAR drafts | planned |
| 9 | Attack simulator: replay, rate tampering, double-spend race, API abuse | planned |
| 10 | Evaluation, compliance mapping, docs | planned |

## Quick start (step 1)

```bash
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e "backend[dev]"
pytest backend -q
docker compose -f infra/docker-compose.yml up --build   # api :8000, web :3000, pg, redis
cd frontend && npm install && npm run dev
```

## Design decisions (defensible in the viva)

- **App factory + injected Settings** — tests never mutate env; config is a
  single validated boundary (pydantic-settings), satisfying ASVS V14.
- **Security headers middleware from day 1** — cheap, and demonstrates
  defence-in-depth is a cross-cutting concern, not a feature.
- **CI blocks on lint, types, bandit and tests; pip-audit is advisory** —
  vulnerability DB outages shouldn't turn the build red, but the signal is
  still recorded every run.
- **Compose healthchecks + `depends_on: service_healthy`** — integration
  tests against real Postgres/Redis, not mocks only.

MIT — see [LICENSE](LICENSE).
