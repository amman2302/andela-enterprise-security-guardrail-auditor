"""Application factory ``create_app(services, config)``.

The composition root (``auditor.bootstrap.asgi``) builds the services; this module only
assembles HTTP concerns: versioned routers, optional API-key auth, CORS restricted to the
dashboard origins, request-size guard, security headers and structured errors.
"""

from __future__ import annotations

import logging

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from auditor.api.dependencies import ApiConfig, ApiServices, require_api_key
from auditor.api.errors import error_response, install_error_handlers
from auditor.api.routers import health, policies, scans, stats
from auditor.api.schemas import API_PREFIX

log = logging.getLogger("auditor.api")
MULTIPART_OVERHEAD = 256 * 1024

DESCRIPTION = """
Offline security auditor for **Terraform** and **CloudFormation**.

Upload IaC files, get findings mapped to a policy-as-code baseline, a 0-100 **risk score**
(a prioritisation indicator, not a compliance percentage), history, trends and SARIF.

**Authentication.** When the server sets `AUDITOR_API_KEY`, every `/api/v1` call needs the
`X-API-Key` header. This is a deliberately simple MVP control; production deployments need
OIDC/SSO, per-user RBAC and tenant isolation (future hardening).
"""

TAGS = [
    {"name": "scans", "description": "Upload files, run scans, read results and reports."},
    {"name": "rules", "description": "The active security baseline."},
    {"name": "stats", "description": "Aggregates for dashboards."},
    {"name": "health", "description": "Liveness and dependency checks."},
]


class _SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith(API_PREFIX):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


class _BodyTooLarge(StarletteHTTPException):
    """Raised from ``receive`` once a streamed body passes the limit. It is an HTTPException,
    so FastAPI's body parsing re-raises it unchanged and it becomes a structured 413."""

    def __init__(self) -> None:
        super().__init__(status_code=413, detail="Upload too large.")


class _BodySizeGuard:
    """Pure ASGI request-size limit with structured errors.

    * A declared ``Content-Length`` above the limit is rejected before any body is read.
    * A body without ``Content-Length`` (chunked) is counted as it streams; once it passes the
      limit the request is aborted, so an oversized upload is never spooled to disk in full.

    (FastAPI's own ``max_body_size`` answers with a plain-text 413, hence this guard.)
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self._max = max_bytes + MULTIPART_OVERHEAD
        self._limit_mb = max_bytes // (1024 * 1024)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        length = dict(scope.get("headers") or []).get(b"content-length")
        if length is not None and (not length.isdigit() or int(length) > self._max):
            response = (
                error_response(413, "payload_too_large", f"Upload exceeds {self._limit_mb} MB.")
                if length.isdigit()
                else error_response(400, "bad_request", "Invalid Content-Length header.")
            )
            await response(scope, receive, send)
            return
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self._max:
                    raise _BodyTooLarge()
            return message

        await self.app(scope, limited_receive, send)


def create_app(services: ApiServices, config: ApiConfig) -> FastAPI:
    app = FastAPI(
        title="IaC Security Auditor API",
        version=config.version,
        description=DESCRIPTION,
        openapi_tags=TAGS,
        docs_url="/docs",
        redoc_url=None,
    )
    app.state.services = services
    app.state.config = config
    if config.api_key is None:
        log.warning("AUDITOR_API_KEY is not set: the API is unauthenticated (development only).")

    app.add_middleware(_BodySizeGuard, max_bytes=config.upload_limits.max_total_bytes)
    app.add_middleware(_SecurityHeaders)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(config.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["X-API-Key", "Content-Type"],
        max_age=600,
    )
    install_error_handlers(app)
    secured = [Depends(require_api_key)]
    for module in (scans, policies, stats):
        app.include_router(module.router, prefix=API_PREFIX, dependencies=secured)
    app.include_router(health.router)
    return app
