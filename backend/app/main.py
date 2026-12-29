"""FXGuard API application factory.

Step 1 ships the factory, security headers middleware and /health. Auth,
wallets, rates, conversion and the fraud engine are added in later steps.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.core.config import Settings, get_settings


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the app; tests pass their own Settings (no env mutation)."""
    settings = settings or get_settings()
    app = FastAPI(title="FXGuard", version="0.1.0")
    app.state.settings = settings

    if settings.jwt_secret:
        secret = settings.jwt_secret
    elif settings.env == "dev":
        import secrets

        secret = secrets.token_urlsafe(48)  # ephemeral: tokens die with the process
    else:
        raise RuntimeError("JWT_SECRET must be set outside dev (ASVS V6.4)")

    from app.core.db import init_models, make_engine, session_factory
    from app.core.security import TokenService

    engine = make_engine(settings.database_url)
    init_models(engine)
    app.state.engine = engine
    app.state.session_factory = session_factory(engine)
    app.state.tokens = TokenService(
        secret, settings.access_token_ttl_s, settings.refresh_token_ttl_s
    )

    from app.api.auth import router as auth_router
    from app.api.quotes import router as quotes_router
    from app.api.rates import router as rates_router
    from app.api.wallets import ledger_error_handler
    from app.api.wallets import router as wallets_router
    from app.core.ledger import LedgerError
    from app.services.rates import RateService, SimulatedSource

    redis_client: Any
    if settings.use_fakeredis:
        import fakeredis

        redis_client = fakeredis.FakeStrictRedis(decode_responses=True)
    else:
        import redis

        redis_client = redis.Redis.from_url(settings.redis_url, decode_responses=True)
    app.state.rates = RateService(
        redis_client,
        sources=[SimulatedSource("feedA", seed=11), SimulatedSource("feedB", seed=42)],
        ttl_s=settings.rate_ttl_s,
        max_deviation_bps=settings.rate_max_deviation_bps,
    )

    app.add_exception_handler(LedgerError, ledger_error_handler)
    app.include_router(auth_router)
    app.include_router(wallets_router)
    app.include_router(rates_router)
    app.include_router(quotes_router)

    if settings.signing_secret:
        from app.core.signing import SignedRequestsMiddleware

        app.add_middleware(
            SignedRequestsMiddleware, secret=settings.signing_secret, redis_client=redis_client
        )

    from app.api.audit import router as audit_router

    app.include_router(audit_router)

    from app.api.fraud import router as fraud_router

    app.include_router(fraud_router)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        """Baseline ASVS V12 headers on every response."""
        response: JSONResponse = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "fxguard-api", "env": settings.env}

    return app


app = create_app()
