"""Wallet endpoints (step 3): create, list, deposit, withdraw, transfer.

Play money only — deposits credit against a per-currency system float
account, keeping every journal balanced (true double-entry).
"""

from __future__ import annotations

import json
from decimal import Decimal
from typing import Annotated, Any

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.auth import get_db
from app.core.ledger import LedgerError, Leg, money, post_journal
from app.core.security import TokenService
from app.models import Account, IdempotencyKey

router = APIRouter(prefix="/v1/wallets", tags=["wallets"])

SUPPORTED = {"USD", "EUR", "GBP", "INR", "JPY"}
SYSTEM_USER = 0


def current_user(request: Request, authorization: Annotated[str, Header()] = "") -> int:
    tokens: TokenService = request.app.state.tokens
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    try:
        claims = tokens.verify_access(authorization.removeprefix("Bearer "))
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid token") from None
    return int(str(claims["sub"]))


Db = Annotated[Session, Depends(get_db)]
Uid = Annotated[int, Depends(current_user)]


class CreateIn(BaseModel):
    currency: str = Field(min_length=3, max_length=3, pattern="^[A-Za-z]{3}$")


class AmountIn(BaseModel):
    amount: str | int  # decimal string or integer minor-safe; floats rejected

    def decimal(self) -> Decimal:
        return money(self.amount)


class TransferIn(AmountIn):
    currency: str = Field(min_length=3, max_length=3, pattern="^[A-Za-z]{3}$")
    recipient_email: str = Field(max_length=254)


def _get_or_create(db: Session, user_id: int, currency: str) -> Account:
    currency = currency.upper()
    acct = db.scalar(
        select(Account).where(Account.user_id == user_id, Account.currency == currency)
    )
    if acct is None:
        acct = Account(
            user_id=user_id,
            currency=currency,
            balance=Decimal("0.00"),
            allow_negative=(user_id == SYSTEM_USER),
        )
        db.add(acct)
        db.commit()
        db.refresh(acct)
    return acct


def _idempotent(db: Session, key: str | None, user_id: int, produce: Any) -> Any:
    """Replay-safe execution: same Idempotency-Key returns the first result."""
    if not key:
        return produce()
    row = db.get(IdempotencyKey, key)
    if row is not None:
        if row.user_id != user_id:
            raise HTTPException(status_code=409, detail="key owned by another user")
        return json.loads(row.response)
    result = produce()
    db.add(IdempotencyKey(key=key, user_id=user_id, response=json.dumps(result)))
    db.commit()
    return result


@router.post("", status_code=201)
def create_wallet(body: CreateIn, db: Db, uid: Uid) -> dict[str, Any]:
    if body.currency.upper() not in SUPPORTED:
        raise HTTPException(status_code=422, detail="unsupported currency")
    acct = _get_or_create(db, uid, body.currency)
    return {"account_id": acct.id, "currency": acct.currency, "balance": str(acct.balance)}


@router.get("")
def list_wallets(db: Db, uid: Uid) -> list[dict[str, Any]]:
    rows = db.scalars(select(Account).where(Account.user_id == uid, Account.is_active)).all()
    return [{"account_id": r.id, "currency": r.currency, "balance": str(r.balance)} for r in rows]


@router.post("/{currency}/deposit")
def deposit(
    currency: str,
    body: AmountIn,
    db: Db,
    uid: Uid,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> dict[str, Any]:
    amt = body.decimal()

    def produce() -> dict[str, Any]:
        user_acct = _get_or_create(db, uid, currency)
        float_acct = _get_or_create(db, SYSTEM_USER, currency)
        journal = post_journal(
            db,
            [
                Leg(user_acct.id, "debit", amt, "deposit"),
                Leg(float_acct.id, "credit", amt, "deposit"),
            ],
        )
        db.commit()
        return {
            "journal_id": journal,
            "currency": user_acct.currency,
            "balance": str(user_acct.balance),
        }

    return _idempotent(db, idempotency_key, uid, produce)


@router.post("/{currency}/withdraw")
def withdraw(
    currency: str,
    body: AmountIn,
    db: Db,
    uid: Uid,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> dict[str, Any]:
    amt = body.decimal()

    def produce() -> dict[str, Any]:
        user_acct = db.scalar(
            select(Account).where(Account.user_id == uid, Account.currency == currency.upper())
        )
        if user_acct is None:
            raise HTTPException(status_code=404, detail="no wallet")
        float_acct = _get_or_create(db, SYSTEM_USER, currency)
        journal = post_journal(
            db,
            [
                Leg(user_acct.id, "credit", amt, "withdrawal"),
                Leg(float_acct.id, "debit", amt, "withdrawal"),
            ],
        )
        db.commit()
        return {
            "journal_id": journal,
            "currency": user_acct.currency,
            "balance": str(user_acct.balance),
        }

    return _idempotent(db, idempotency_key, uid, produce)


@router.post("/transfer")
def transfer(
    body: TransferIn,
    db: Db,
    uid: Uid,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> dict[str, Any]:
    """Same-currency peer transfer; both legs commit atomically or not at all."""
    amt = body.decimal()
    ccy = body.currency.upper()

    def produce() -> dict[str, Any]:
        from app.models import User

        src = db.scalar(select(Account).where(Account.user_id == uid, Account.currency == ccy))
        recipient = db.scalar(
            select(User).where(User.email == body.recipient_email.strip().lower())
        )
        if src is None:
            raise HTTPException(status_code=404, detail="no source wallet")
        if recipient is None or recipient.id == uid:
            raise HTTPException(status_code=404, detail="unknown recipient")
        dst = _get_or_create(db, recipient.id, ccy)
        journal = post_journal(
            db,
            [
                Leg(dst.id, "debit", amt, "transfer"),
                Leg(src.id, "credit", amt, "transfer"),
            ],
        )
        db.commit()
        return {"journal_id": journal, "currency": ccy, "balance": str(src.balance)}

    return _idempotent(db, idempotency_key, uid, produce)


def ledger_error_handler(_request: Request, exc: Exception) -> JSONResponse:
    """Registered in create_app for LedgerError: maps failures to 4xx/5xx."""
    if not isinstance(exc, LedgerError):
        raise exc
    from app.core.ledger import InsufficientFunds, InvalidAmount, UnbalancedJournal

    if isinstance(exc, InsufficientFunds):
        return JSONResponse({"detail": "insufficient funds"}, status_code=422)
    if isinstance(exc, InvalidAmount):
        return JSONResponse({"detail": str(exc)}, status_code=422)
    if isinstance(exc, UnbalancedJournal):
        return JSONResponse({"detail": "journal imbalance"}, status_code=500)
    return JSONResponse({"detail": str(exc)}, status_code=400)
