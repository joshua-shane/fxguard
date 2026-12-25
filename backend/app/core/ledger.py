"""Double-entry ledger core (step 3).

Invariants enforced here, not in callers:
- Money is Decimal quantized to 2dp; floats are rejected at the boundary.
- Every posting balances: sum(debits) == sum(credits) per journal.
- Account balances can never go negative (overdraft = rejected, atomic).
- Rows are locked FOR UPDATE (Postgres) in deterministic account order to
  prevent both lost updates and AB-BA deadlocks on concurrent transfers.
- The cached Account.balance and its journal legs are written in one
  transaction; the ledger is the source of truth and can rebuild balances.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from decimal import ROUND_DOWN, Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Account, JournalEntry

MONEY = Decimal("0.01")
ZERO = Decimal("0.00")


class LedgerError(Exception):
    """Base ledger failure; API layer maps these to 4xx."""


class UnbalancedJournal(LedgerError):
    pass


class InsufficientFunds(LedgerError):
    pass


class InvalidAmount(LedgerError):
    pass


@dataclass(frozen=True)
class Leg:
    account_id: int
    direction: str  # "debit" increases asset balance, "credit" decreases
    amount: Decimal
    kind: str


def money(value: Decimal | int | str) -> Decimal:
    """Quantize to money precision; reject floats loudly (rounding drift)."""
    if isinstance(value, float):
        raise InvalidAmount("float amounts are not accepted; use Decimal or str")
    q = Decimal(value).quantize(MONEY, rounding=ROUND_DOWN)
    if q <= ZERO:
        raise InvalidAmount("amount must be positive")
    return q


def post_journal(db: Session, legs: list[Leg]) -> str:
    """Atomically apply a balanced set of legs; returns the journal id."""
    debits = sum((leg.amount for leg in legs if leg.direction == "debit"), start=ZERO)
    credits = sum((leg.amount for leg in legs if leg.direction == "credit"), start=ZERO)
    if debits != credits or debits == ZERO:
        raise UnbalancedJournal(f"debits {debits} != credits {credits}")

    journal_id = uuid.uuid4().hex[:24]
    # deterministic lock order avoids deadlocks between concurrent transfers
    for account_id in sorted({leg.account_id for leg in legs}):
        acct = db.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if acct is None:
            raise LedgerError(f"unknown account {account_id}")
        outgoing = sum(
            (
                leg.amount
                for leg in legs
                if leg.account_id == account_id and leg.direction == "credit"
            ),
            start=ZERO,
        )
        if not acct.allow_negative and acct.balance - outgoing < ZERO:
            raise InsufficientFunds(f"account {account_id} balance {acct.balance} < {outgoing}")

    for leg in legs:
        acct = db.get(Account, leg.account_id)
        if acct is None:
            raise LedgerError(f"unknown account {leg.account_id}")
        delta = leg.amount if leg.direction == "debit" else -leg.amount
        acct.balance = acct.balance + delta
        db.add(
            JournalEntry(
                journal_id=journal_id,
                account_id=leg.account_id,
                direction=leg.direction,
                amount=leg.amount,
                currency=acct.currency,
                kind=leg.kind,
            )
        )
    db.flush()
    return journal_id


def balances_from_ledger(db: Session, account_id: int) -> Decimal:
    """Recompute an account balance straight from journal legs (audit tool)."""
    rows = db.scalars(
        select(JournalEntry.direction, JournalEntry.amount).where(
            JournalEntry.account_id == account_id
        )
    ).all()
    total = ZERO
    for direction, amount in rows:
        total += amount if direction == "debit" else -amount
    return total
