"""Hash-chained audit log (step 6).

Every entry embeds the previous entry's hash, so any edit, insertion or
deletion breaks the chain from that point on — cheap tamper evidence that
complements the double-entry ledger (money invariants vs. event invariants).

Design notes for the viva:
- entry_hash = SHA-256(seq || prev_hash || canonical_json(payload))
- Genesis uses a fixed prev_hash; verification is O(n) and can run in CI.
- Appended inside the caller's transaction: an action and its audit entry
  commit or roll back together.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AuditEntry

GENESIS = "0" * 64


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def entry_hash(seq: int, prev_hash: str, payload: dict[str, Any]) -> str:
    return hashlib.sha256(f"{seq}|{prev_hash}|".encode() + _canonical(payload)).hexdigest()


def append_event(db: Session, event: str, payload: dict[str, Any]) -> AuditEntry:
    """Append one chained audit record; returns the row (flushed, not committed)."""
    last_seq = db.scalar(select(func.max(AuditEntry.seq))) or 0
    last = db.scalar(select(AuditEntry).where(AuditEntry.seq == last_seq)) if last_seq else None
    prev = last.entry_hash if last else GENESIS
    body = {"event": event, **payload}
    seq = last_seq + 1
    row = AuditEntry(
        seq=seq,
        event=event,
        payload=body,
        prev_hash=prev,
        entry_hash=entry_hash(seq, prev, body),
    )
    db.add(row)
    db.flush()
    return row


def verify_chain(db: Session) -> dict[str, Any]:
    """Walk the chain; report the first divergence (or full integrity)."""
    rows = db.scalars(select(AuditEntry).order_by(AuditEntry.seq)).all()
    prev = GENESIS
    expected_seq = 1
    for row in rows:
        if row.seq != expected_seq:
            return {"intact": False, "reason": "sequence gap/deletion", "at_seq": row.seq}
        if row.prev_hash != prev:
            return {"intact": False, "reason": "chain break (prev_hash)", "at_seq": row.seq}
        if entry_hash(row.seq, row.prev_hash, row.payload) != row.entry_hash:
            return {"intact": False, "reason": "payload tampered", "at_seq": row.seq}
        prev = row.entry_hash
        expected_seq += 1
    return {"intact": True, "length": len(rows), "head": prev}
