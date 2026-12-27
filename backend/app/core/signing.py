"""HMAC request signing with nonce-based replay protection (step 6).

Active when SIGNING_SECRET is set. Clients sign:
    signature = HMAC-SHA256(secret, timestamp | nonce | path | sha256(body))
and send X-Timestamp, X-Nonce, X-Signature. The server enforces a ±5-minute
clock window and single-use nonces via Redis SETNX — a captured request cannot
be replayed, and tampering with the body invalidates the signature.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

PROTECTED_PREFIXES = ("/v1/wallets", "/v1/quotes")
WINDOW_S = 300


def compute_signature(secret: str, timestamp: str, nonce: str, path: str, body: bytes) -> str:
    digest = hashlib.sha256(body).hexdigest()
    message = f"{timestamp}|{nonce}|{path}|{digest}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


class SignedRequestsMiddleware(BaseHTTPMiddleware):
    """Reject unsigned/stale/replayed/tampered writes to money endpoints."""

    def __init__(self, app, secret: str, redis_client: object) -> None:
        super().__init__(app)
        self.secret = secret
        self.redis: Any = redis_client

    async def dispatch(self, request: Request, call_next):  # type: ignore[no-untyped-def]
        if request.method not in (
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
        ) or not request.url.path.startswith(PROTECTED_PREFIXES):
            return await call_next(request)

        ts = request.headers.get("X-Timestamp", "")
        nonce = request.headers.get("X-Nonce", "")
        sig = request.headers.get("X-Signature", "")
        if not (ts and nonce and sig):
            return JSONResponse({"detail": "signed request required"}, status_code=401)
        try:
            skew = abs(time.time() - float(ts))
        except ValueError:
            return JSONResponse({"detail": "bad timestamp"}, status_code=401)
        if skew > WINDOW_S:
            return JSONResponse({"detail": "request timestamp outside window"}, status_code=401)

        body = await request.body()
        expected = compute_signature(self.secret, ts, nonce, request.url.path, body)
        if not hmac.compare_digest(expected, sig):
            return JSONResponse({"detail": "invalid signature"}, status_code=401)

        # single-use nonce: SETNX with TTL 2*window covers clock skew both ways
        if self.redis.set(f"fx:nonce:{nonce}", "1", nx=True, ex=2 * WINDOW_S) is None:
            return JSONResponse({"detail": "nonce already used (replay)"}, status_code=401)
        return await call_next(request)
