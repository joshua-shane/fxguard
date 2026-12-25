"""Rate endpoints (step 4)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request

from app.services.rates import RateService, SourcesDisagree, UnknownPair

router = APIRouter(prefix="/v1/rates", tags=["rates"])


def get_rates(request: Request) -> RateService:
    service: RateService = request.app.state.rates
    return service


Rates = Annotated[RateService, Depends(get_rates)]


@router.get("/{base}/{quote}")
def get_rate(base: str, quote: str, rates: Rates) -> dict[str, Any]:
    pair = f"{base.upper()}{quote.upper()}"
    try:
        return rates.mid(pair)  # type: ignore[no-any-return]
    except UnknownPair:
        raise HTTPException(status_code=422, detail="unsupported pair") from None
    except SourcesDisagree:
        raise HTTPException(status_code=503, detail="rate sources disagree; retry later") from None


@router.post("/{base}/{quote}/refresh")
def refresh_rate(base: str, quote: str, rates: Rates) -> dict[str, Any]:
    pair = f"{base.upper()}{quote.upper()}"
    try:
        return rates.mid(pair, refresh=True)  # type: ignore[no-any-return]
    except UnknownPair:
        raise HTTPException(status_code=422, detail="unsupported pair") from None
    except SourcesDisagree:
        raise HTTPException(status_code=503, detail="rate sources disagree; retry later") from None
