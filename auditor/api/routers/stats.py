"""``GET /api/v1/stats/trend``: risk trend for the dashboard."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from auditor.api.dependencies import ApiServices, get_services
from auditor.api.schemas import TrendPointOut, TrendResponse

router = APIRouter(prefix="/stats", tags=["stats"])


@router.get(
    "/trend",
    response_model=TrendResponse,
    summary="Risk score trend",
    description="Most recent completed scans (oldest first), optionally for one source.",
)
def trend(
    services: ApiServices = Depends(get_services),
    source_name: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=365)] = 30,
) -> TrendResponse:
    points = services.queries.trends(source_name=source_name, limit=limit)
    return TrendResponse(
        source_name=source_name, points=[TrendPointOut.from_domain(p) for p in points]
    )
