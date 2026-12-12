"""API wiring contracts: the services the composition root injects, configuration, and the
optional API-key dependency. This module imports only application/ports, never adapters."""

from __future__ import annotations

import hmac
from collections.abc import Callable
from dataclasses import dataclass, field

from fastapi import Depends, Request
from fastapi.security import APIKeyHeader

from auditor.api.uploads import UploadLimits
from auditor.application.policy_service import PolicyService
from auditor.application.query_service import QueryService
from auditor.application.report_service import ReportService
from auditor.ports.inbound import RunScanUseCase


@dataclass(frozen=True, slots=True)
class ApiConfig:
    """``api_key=None`` disables authentication (local development only)."""

    api_key: str | None = field(default=None, repr=False)  # never shown in logs/reprs
    cors_origins: tuple[str, ...] = ("http://localhost:8501", "http://127.0.0.1:8501")
    upload_limits: UploadLimits = UploadLimits()
    version: str = "0.1.0"

    def __post_init__(self) -> None:
        if self.api_key is not None and len(self.api_key) < 16:
            raise ValueError("AUDITOR_API_KEY must be at least 16 characters when set.")
        if "*" in self.cors_origins:
            raise ValueError("Wildcard CORS origins are not allowed.")


@dataclass(frozen=True, slots=True)
class ApiServices:
    """Use cases the routers call. Built by ``auditor.bootstrap``."""

    run_scan: RunScanUseCase
    queries: QueryService
    reports: ReportService
    policies: PolicyService
    database_ok: Callable[[], bool]


class AuthError(Exception):
    """Missing or wrong API key (mapped to 401)."""


api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="Required when the server sets AUDITOR_API_KEY. Production deployments should "
    "replace this with OIDC/SSO and RBAC (future hardening).",
)


def get_services(request: Request) -> ApiServices:
    services: ApiServices = request.app.state.services
    return services


def get_config(request: Request) -> ApiConfig:
    config: ApiConfig = request.app.state.config
    return config


def require_api_key(
    key: str | None = Depends(api_key_header),
    config: ApiConfig = Depends(get_config),
) -> None:
    if config.api_key is None:
        return
    if key is None or not hmac.compare_digest(key.encode(), config.api_key.encode()):
        raise AuthError()
