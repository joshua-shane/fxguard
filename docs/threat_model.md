# STRIDE threat model — FXGuard

Scope: the FastAPI money path (auth → wallets → rates → quotes/convert) plus
its infrastructure (Postgres, Redis, React client). Synthetic/play money, but
modelled with production-grade severity.

| # | Category | Threat | Example attack | Mitigation (implemented) | Residual risk |
|---|---|---|---|---|---|
| 1 | **S**poofing | Attacker authenticates as another user | Credential stuffing, stolen JWT | Argon2id + lockout (5/15 min), short-lived HS256 access tokens, refresh rotation with family revocation, TOTP MFA | Phished TOTP device; → step 7 velocity rules |
| 2 | **T**ampering | Modify a quote/amount in flight | Client sends `amount: 999` on a 100-quote | Quotes are server-side records; convert takes only `quote_id`; HMAC request signing covers body+path+timestamp on all money writes | Compromised TLS termination → HSTS/cert pinning at edge |
| 3 | **R**epudiation | User denies a conversion | "I never converted 500 USD" | Hash-chained audit log (`app/core/audit.py`): register, login failures and conversions are chained; `GET /v1/audit/verify` proves integrity; double-entry ledger independently reconstructs balances | Operator with DB write access can rewrite the whole chain → export chain heads off-box (same pattern as RiskLens checkpoints) |
| 4 | **I**nformation disclosure | Leak emails, balances, secrets | IDOR on `/v1/quotes/{id}` | Every query is scoped by the bearer's `user_id`; uniform errors prevent enumeration; secrets env-only; no PII (synthetic) | Timing side-channels on fee rounding |
| 5 | **D**enial of service | Exhaust rate feed or DB pool | Flood `/v1/quotes` to churn Redis | Redis-cached mids with TTL, nonce store bounded by TTL, per-user auth lockout; compose healthchecks; Postgres `FOR UPDATE` prevents write pile-ups on hot accounts | Global API rate limiting is step 9/ops (nginx layer) |
| 6 | **E**levation of privilege | Use a refresh token as access token | `typ` confusion, alg=none | Token type asserted at decode, algorithm pinned to HS256, bearer-only money routes, no admin surface yet | Signing secret rotation (planned step 10 ops note) |

## Cross-cutting

- **Double-entry invariant** — every journal balances (debits == credits) and
  overdrafts are refused under row locks; money conservation is a testable,
  machine-checked property (tests assert per-currency sums stay 0).
- **Fail-closed rate feeds** — one manipulated source yields 503, never a
  wrong price (step 4).
- **Replay protection** — nonce SETNX + ±5-min timestamp window; a captured
  signed request cannot be re-sent (step 6, tested).

## Verification hooks for the viva

```bash
pytest backend/tests/test_security.py -q   # tamper, replay, signing
curl -H "Authorization: Bearer $TOKEN" localhost:8000/v1/audit/verify
```
