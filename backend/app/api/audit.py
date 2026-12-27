"""Audit endpoints (step 6)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.auth import get_db
from app.api.wallets import current_user
from app.core.audit import verify_chain

router = APIRouter(prefix="/v1/audit", tags=["audit"])

Db = Annotated[Session, Depends(get_db)]
Uid = Annotated[int, Depends(current_user)]


@router.get("/verify")
def verify(db: Db, _uid: Uid) -> dict[str, Any]:
    """Integrity check of the hash-chained event log."""
    return verify_chain(db)
