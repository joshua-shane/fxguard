"""Quote + atomic conversion (step 5).

Viva points:
- The quote captures mid, spread and fee at creation; the client sees exactly
  what will be executed. Expiry (default 60 s) bounds stale-rate exposure.
- Conversion is two balanced journals (one per currency) through house
  position accounts — the FX house books the spread/fee as position movement,
  and total money across all accounts stays conserved.
- Row locking (FOR UPDATE on Postgres) + status transition open->consumed
  makes double-conversion of one quote impossible; deterministic lock order
  prevents deadlocks between concurrent conversions.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.ledger import Leg, money, post_journal
from app.models import Account, Quote
from app.services.rates import RateService

HOUSE_USER = 0  # system user owning per-currency position accounts


class QuoteError(Exception):
    pass


class QuoteExpired(QuoteError):
    pass


class QuoteNotOpen(QuoteError):
    pass


class MissingWallet(QuoteError):
    pass


def _apply_spread(mid: Decimal, spread_bps: int) -> Decimal:
    """Customer buys the quote currency: house sells it higher than mid."""
    return mid * (Decimal(10_000) + Decimal(spread_bps)) / Decimal(10_000)


def create_quote(
    db: Session,
    rates: RateService,
    user_id: int,
    from_ccy: str,
    to_ccy: str,
    from_amount: Decimal | int | str,
    *,
    spread_bps: int = 25,
    fee_bps: int = 10,
    min_fee: Decimal = Decimal("1.00"),
    ttl_s: int = 60,
) -> Quote:
    """Lock a rate for a bounded window; computes fee and payout up front."""
    from_ccy, to_ccy = from_ccy.upper(), to_ccy.upper()
    if from_ccy == to_ccy:
        raise QuoteError("identical currencies")
    amount = money(from_amount)
    if (
        db.scalar(select(Account).where(Account.user_id == user_id, Account.currency == from_ccy))
        is None
    ):
        raise MissingWallet(f"no {from_ccy} wallet")

    pair = f"{from_ccy}{to_ccy}"
    try:
        mid = Decimal(str(rates.mid(pair)["mid"]))
    except KeyError:  # unsupported pair from the rate service
        raise QuoteError(f"unsupported pair {pair}") from None

    rate = _apply_spread(mid, spread_bps)
    fee = max(min_fee, (amount * Decimal(fee_bps) / Decimal(10_000)).quantize(Decimal("0.01")))
    net = amount - fee
    if net <= 0:
        raise QuoteError("amount does not cover the fee")
    quote = Quote(
        id=uuid.uuid4().hex[:24],
        user_id=user_id,
        from_ccy=from_ccy,
        to_ccy=to_ccy,
        from_amount=amount,
        rate=rate,
        spread_bps=spread_bps,
        fee=fee,
        to_amount=(net * rate).quantize(Decimal("0.01")),
        expires_at=datetime.now(UTC) + timedelta(seconds=ttl_s),
    )
    db.add(quote)
    db.commit()
    return quote


def convert_quote(db: Session, quote_id: str, user_id: int) -> Quote:
    """Atomically execute a quote. Raises on expiry/replay/insufficient funds."""
    quote = db.scalar(select(Quote).where(Quote.id == quote_id).with_for_update())
    if quote is None or quote.user_id != user_id:
        raise QuoteError("unknown quote")
    if quote.status != "open":
        raise QuoteNotOpen("quote already used")
    if quote.expires_at.replace(tzinfo=quote.expires_at.tzinfo or UTC) < datetime.now(UTC):
        quote.status = "expired"
        db.commit()
        raise QuoteExpired("quote expired, request a new one")

    src = db.scalar(
        select(Account)
        .where(Account.user_id == user_id, Account.currency == quote.from_ccy)
        .with_for_update()
    )
    if src is None:
        raise MissingWallet(f"no {quote.from_ccy} wallet")
    dst = _get_or_create(db, user_id, quote.to_ccy)
    house_from = _get_or_create(db, HOUSE_USER, quote.from_ccy)
    house_to = _get_or_create(db, HOUSE_USER, quote.to_ccy)

    # journal A: customer's from-currency leg -> house position (+ fee to house)
    post_journal(
        db,
        [
            Leg(house_from.id, "debit", quote.from_amount - quote.fee, "conversion"),
            Leg(src.id, "credit", quote.from_amount - quote.fee, "conversion"),
        ],
    )
    # fee leg: house collects the fee in the source currency
    post_journal(
        db,
        [
            Leg(house_from.id, "debit", quote.fee, "fee"),
            Leg(src.id, "credit", quote.fee, "fee"),
        ],
    )
    # journal B: house pays out the target currency
    post_journal(
        db,
        [
            Leg(dst.id, "debit", quote.to_amount, "conversion"),
            Leg(house_to.id, "credit", quote.to_amount, "conversion"),
        ],
    )

    quote.status = "consumed"
    db.commit()
    db.refresh(quote)
    return quote


def _get_or_create(db: Session, user_id: int, currency: str) -> Account:
    acct = db.scalar(
        select(Account).where(Account.user_id == user_id, Account.currency == currency)
    )
    if acct is None:
        acct = Account(
            user_id=user_id,
            currency=currency,
            balance=Decimal("0.00"),
            allow_negative=(user_id == HOUSE_USER or user_id == 0),
        )
        db.add(acct)
        db.commit()
        db.refresh(acct)
    return acct
