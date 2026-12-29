# Changelog

## [0.8.0] — 2026-12-29 (Step 8: Analyst console & SAR)

### Added

- `app/services/sar.py`: deterministic SAR drafting from persisted alerts,
  grouped by typology, watermarked DRAFT ONLY (no LLM, no invented facts).
- `GET /v1/fraud/alerts/{id}/sar` and `POST /v1/fraud/alerts/{id}/resolve`
  (resolution is audit-chained).
- Streamlit analyst console: severity-coloured queue, metrics, SAR editor,
  one-click resolve.
- 4 tests: SAR content/grouping, resolve flow, 404 path, pure-template.

## [0.7.0] — 2026-12-29 (Step 7: Fraud & AML engine)

### Added

- Rule engine (`app/services/fraud_rules.py`): structuring, round-tripping,
  velocity and mule-inflow typologies with configurable thresholds; each alert
  carries severity + human-readable reason, and the aggregate risk score is the
  max severity blend.
- Anomaly model (`app/services/anomaly.py`): IsolationForest over account-day
  behavioural profiles (amount stats, cadence, counterparty diversity, night
  share), trained on deterministic synthetic populations (AUC > 0.95 gate in
  tests), persisted via joblib with lazy load-on-first-use.
- Sanctions screening (`app/services/sanctions.py`): token-containment fuzzy
  matching (typo- and initial-tolerant) against a clearly-synthetic demo
  watchlist; production guidance documented for OFAC/UN feed swap-in.
- `POST /v1/fraud/evaluate` + `GET /v1/fraud/alerts`: combined risk verdict,
  persisted `FraudAlert` rows for the analyst queue, audit-chained event.
- 13 tests incl. per-rule firing, clean-behaviour negatives, fuzzy-match
  precision, endpoint auth and persistence.


## [0.6.0] — 2026-12-27 (Step 6: Security hardening)

### Added

- Hash-chained audit log (`app/core/audit.py`): SHA-256 chain over canonical
  payloads; register/login-failure/conversion events append inside the
  caller's transaction; `GET /v1/audit/verify` walks the chain and pinpoints
  payload tampering, insertion and deletion.
- HMAC request signing middleware (`app/core/signing.py`): timestamp +
  single-use nonce (Redis SETNX, ±5-min window) over body+path for all money
  writes; tampered bodies fail 401.
- STRIDE threat model (`docs/threat_model.md`) mapping each category to the
  implemented control and its residual risk.
- 8 tests: chain integrity/tamper/deletion, unsigned/stale/replayed/tampered
  request rejection, read-path exemption.

## [0.5.0] — 2026-12-26 (Step 5: Quotes & atomic conversion)

### Added

- `Quote` model: rate, spread, fee and payout captured server-side at quote
  time with a bounded validity window (default 60 s).
- Conversion engine: three balanced journals through house position accounts
  (principal, fee, payout) — per-currency conservation holds after every FX
  trade, verified by tests.
- `POST /v1/quotes` and `POST /v1/quotes/{id}/convert` with row-locked
  open→consumed state machine: replay returns 409, expiry 410, drained funds
  422.
- 6 tests incl. double-convert replay and ledger conservation.

### Fixed

- Committed the missing `app/services/__init__.py` packaging file.

## [0.4.0] — 2026-12-24 (Step 4: Rate service)

### Added

- Multi-source rate pipeline: two independent simulated feeds per pair,
  median-based cross-validation with `max_deviation_bps` — fail-closed when
  feeds disagree, so one manipulated source cannot move the published rate.
- Redis-cached mids with short TTL (fakeredis in dev/tests), explicit refresh.
- `GET /v1/rates/{base}/{quote}` + `POST .../refresh`; unknown pairs 422,
  disagreement 503 (never a stale silent fallback).
- 6 tests incl. an 8%-bias feed-tampering scenario reused by step 9.

## [0.3.0] — 2026-12-24 (Step 3: Wallets & double-entry ledger)

### Added

- `Account`, `JournalEntry`, `IdempotencyKey` models; per-currency wallets
  with a unique (user, currency) constraint.
- Ledger core: Decimal-only money type (floats rejected), balanced-journal
  invariant, overdraft rejection, `FOR UPDATE` row locks in deterministic
  account order (deadlock-safe), `balances_from_ledger` audit recomputation.
- Wallet API: create/list, deposit/withdraw against per-currency system
  float accounts (play money), same-currency peer transfers — all bearer-auth
  and idempotency-key guarded with cross-user key rejection.
- Global `LedgerError` → HTTP mapping.
- 7 new tests: conservation, replay, overdraft, atomic transfer, authz.

## [0.2.0] — 2026-12-24 (Step 2: Authentication)

### Added

- Argon2id password hashing (argon2-cffi defaults, rehash detection).
- JWT access (15 min) + refresh tokens, HS256 pinned at decode; refresh
  rotation with family-based reuse detection and revocation.
- TOTP MFA: enroll (provisioning URI) + verify, `mfa` claim in access tokens.
- Account protection: 5-failure lockout (15 min), timing-equalised login,
  uniform errors (ASVS V2.2/V2.3).
- `User` / `RefreshToken` models, SQLite-for-tests / Postgres-for-deploy
  engine helper; auth endpoints under `/v1/auth/*`.
- 9 backend tests covering register, login, lockout, MFA, rotation, reuse,
  logout and expiry.

## [0.1.0] — 2026-12-22 (Step 1: Scaffold)

- Monorepo: FastAPI app factory with security-headers middleware, React+TS
  shell, Docker Compose (postgres/redis/api/web), CI with ruff, mypy, bandit,
  pip-audit, pytest, vitest and a live-service integration job.
