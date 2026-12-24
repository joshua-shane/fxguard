# Changelog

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
