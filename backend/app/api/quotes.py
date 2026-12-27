"""Quote endpoints (step 5)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import get_db
from app.api.wallets import current_user
from app.core.quotes import (
    MissingWallet,
    QuoteError,
    QuoteExpired,
    QuoteNotOpen,
    convert_quote,
    create_quote,
)
from app.services.rates import RateService

router = APIRouter(prefix="/v1/quotes", tags=["quotes"])

Db = Annotated[Session, Depends(get_db)]
Uid = Annotated[int, Depends(current_user)]


class QuoteIn(BaseModel):
    from_currency: str = Field(min_length=3, max_length=3, pattern="^[A-Za-z]{3}$")
    to_currency: str = Field(min_length=3, max_length=3, pattern="^[A-Za-z]{3}$")
    amount: str | int


def _quote_body(q: Any) -> dict[str, Any]:
    return {
        "quote_id": q.id,
        "pair": f"{q.from_ccy}{q.to_ccy}",
        "from_amount": str(q.from_amount),
        "rate": str(q.rate),
        "fee": str(q.fee),
        "to_amount": str(q.to_amount),
        "status": q.status,
        "expires_at": q.expires_at.isoformat(),
    }


@router.post("", status_code=201)
def request_quote(body: QuoteIn, db: Db, uid: Uid, request: Request) -> dict[str, Any]:
    rates: RateService = request.app.state.rates
    settings = request.app.state.settings
    try:
        quote = create_quote(
            db,
            rates,
            uid,
            body.from_currency,
            body.to_currency,
            body.amount,
            spread_bps=settings.quote_spread_bps,
            fee_bps=settings.quote_fee_bps,
            ttl_s=settings.quote_ttl_s,
        )
    except MissingWallet as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except QuoteError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return _quote_body(quote)


@router.post("/{quote_id}/convert")
def convert(quote_id: str, db: Db, uid: Uid) -> dict[str, Any]:
    try:
        quote = convert_quote(db, quote_id, uid)
    except QuoteExpired:
        raise HTTPException(status_code=410, detail="quote expired") from None
    except QuoteNotOpen:
        raise HTTPException(status_code=409, detail="quote already used") from None
    except QuoteError:
        raise HTTPException(status_code=404, detail="unknown quote") from None
    from app.core.audit import append_event

    append_event(
        db,
        "fx.converted",
        {
            "quote_id": quote.id,
            "user_id": uid,
            "pair": f"{quote.from_ccy}{quote.to_ccy}",
            "from_amount": str(quote.from_amount),
            "to_amount": str(quote.to_amount),
        },
    )
    db.commit()
    return _quote_body(quote)
