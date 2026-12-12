"""``GET /health``: liveness plus a database check. Unauthenticated, no sensitive data."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response

from auditor.api.dependencies import ApiConfig, ApiServices, get_config, get_services
from auditor.api.schemas import HealthResponse

router = APIRouter(tags=["health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Health check",
    responses={503: {"model": HealthResponse, "description": "Database unavailable"}},
)
def health(
    response: Response,
    services: ApiServices = Depends(get_services),
    config: ApiConfig = Depends(get_config),
) -> HealthResponse:
    try:
        db_ok = services.database_ok()
    except Exception:  # noqa: BLE001 - health must never raise
        db_ok = False
    if not db_ok:
        response.status_code = 503
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        version=config.version,
        database="ok" if db_ok else "unavailable",
        auth_enabled=config.api_key is not None,
    )
