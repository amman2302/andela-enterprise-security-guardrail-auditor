"""Structured error responses: ``{"error": {"code", "message", "details"}}``.

Messages are safe to show: no stack traces, SQL, file-system paths or request bodies.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from auditor.api.dependencies import AuthError
from auditor.api.uploads import UploadError
from auditor.application.report_service import UnknownReportFormatError
from auditor.domain.errors import (
    InputValidationError,
    PolicyValidationError,
    RepositoryError,
    ScanNotFoundError,
)

log = logging.getLogger("auditor.api")

_HTTP_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
    429: "too_many_requests",
    503: "service_unavailable",
}


def error_response(
    status: int,
    code: str,
    message: str,
    details: list[dict[str, str | None]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        headers=headers,
        content={"error": {"code": code, "message": message, "details": details or []}},
    )


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(UploadError)
    async def _upload(_: Request, exc: UploadError) -> JSONResponse:
        return error_response(exc.status_code, exc.code, exc.message)

    @app.exception_handler(AuthError)
    async def _auth(_: Request, __: AuthError) -> JSONResponse:
        return error_response(
            401,
            "unauthorized",
            "A valid X-API-Key header is required.",
            headers={"WWW-Authenticate": "APIKey"},
        )

    @app.exception_handler(ScanNotFoundError)
    async def _not_found(_: Request, exc: ScanNotFoundError) -> JSONResponse:
        return error_response(404, "scan_not_found", f"Scan '{exc}' was not found.")

    @app.exception_handler(UnknownReportFormatError)
    async def _format(_: Request, exc: UnknownReportFormatError) -> JSONResponse:
        return error_response(404, "unknown_report_format", str(exc))

    @app.exception_handler(InputValidationError)
    async def _input(_: Request, exc: InputValidationError) -> JSONResponse:
        return error_response(400, "invalid_input", str(exc))

    @app.exception_handler(RepositoryError)
    async def _repo(_: Request, exc: RepositoryError) -> JSONResponse:
        log.error("repository error: %s", exc)
        return error_response(503, "storage_unavailable", str(exc))

    @app.exception_handler(PolicyValidationError)
    async def _policy(_: Request, exc: PolicyValidationError) -> JSONResponse:
        log.error("policy error: %s", exc)
        return error_response(
            500, "policy_invalid", "The server's security policy is invalid; contact the operator."
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        details: list[dict[str, str | None]] = [
            {
                "field": ".".join(str(p) for p in e.get("loc", ()) if p != "body") or None,
                "message": str(e.get("msg", "invalid value")),
            }
            for e in exc.errors()
        ]
        return error_response(422, "validation_error", "The request is invalid.", details)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        message = exc.detail if isinstance(exc.detail, str) else "Request failed."
        if exc.status_code == 413:
            limit = request.app.state.config.upload_limits.max_total_bytes // (1024 * 1024)
            message = f"Upload exceeds {limit} MB."
        return error_response(
            exc.status_code,
            _HTTP_CODES.get(exc.status_code, "error"),
            message,
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def _unexpected(_: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error (%s)", type(exc).__name__)
        return error_response(500, "internal_error", "An unexpected error occurred.")
