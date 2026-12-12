"""``GET /api/v1/rules``: the active baseline (read-only in the MVP)."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from auditor.api.dependencies import ApiServices, get_services
from auditor.api.schemas import RulesResponse

router = APIRouter(tags=["rules"])


@router.get("/rules", response_model=RulesResponse, summary="Active security rules")
def list_rules(services: ApiServices = Depends(get_services)) -> RulesResponse:
    return RulesResponse.from_domain(services.policies.active_policy())
