"""httpx wrapper for the REST API used by the dashboard (timeouts, auth header, errors).

The dashboard never imports ``auditor``: everything goes through ``/api/v1`` so it gets the
same validation, limits and authentication as any other client.
"""

from __future__ import annotations

import os
from typing import Any

import httpx


class DashboardApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class DashboardApiClient:
    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        timeout: float = 30.0,
        client: httpx.Client | None = None,
    ) -> None:
        base_url = base_url or os.environ.get("AUDITOR_API_BASE_URL", "http://127.0.0.1:8000")
        api_key = api_key if api_key is not None else os.environ.get("AUDITOR_API_KEY")
        self._client = client or httpx.Client(base_url=base_url, timeout=timeout)
        if api_key:
            self._client.headers["X-API-Key"] = api_key

    @property
    def base_url(self) -> str:
        return str(self._client.base_url)

    def _get(self, url: str, **params: Any) -> Any:
        return self._handle(
            lambda: self._client.get(
                url, params={k: v for k, v in params.items() if v not in (None, [], "")}
            )
        )

    def _handle(self, call: Any) -> Any:
        try:
            resp: httpx.Response = call()
        except httpx.HTTPError as exc:
            raise DashboardApiError(
                0, "connection_error", f"API unreachable ({type(exc).__name__})."
            ) from None
        if resp.is_error:
            try:
                err = resp.json()["error"]
                raise DashboardApiError(resp.status_code, err["code"], err["message"])
            except (ValueError, KeyError, TypeError):
                raise DashboardApiError(
                    resp.status_code, "http_error", f"HTTP {resp.status_code}"
                ) from None
        return resp.json()

    def health(self) -> dict[str, Any]:
        try:
            resp = self._client.get("/health")
            return dict(resp.json())
        except (httpx.HTTPError, ValueError):
            return {"status": "unreachable", "database": "unknown"}

    def list_scans(
        self, source_name: str | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return dict(self._get("/api/v1/scans", source_name=source_name, limit=limit, offset=offset))

    def get_scan(self, scan_id: str) -> dict[str, Any]:
        return dict(self._get(f"/api/v1/scans/{scan_id}"))

    def findings(
        self,
        scan_id: str,
        severity: list[str] | None = None,
        rule_id: list[str] | None = None,
        file: str | None = None,
        limit: int = 1000,
    ) -> dict[str, Any]:
        return dict(
            self._get(
                f"/api/v1/scans/{scan_id}/findings",
                severity=severity,
                rule_id=rule_id,
                file=file,
                limit=limit,
            )
        )

    def rules(self) -> dict[str, Any]:
        return dict(self._get("/api/v1/rules"))

    def trend(self, source_name: str | None = None, limit: int = 30) -> dict[str, Any]:
        return dict(self._get("/api/v1/stats/trend", source_name=source_name, limit=limit))

    def upload(self, files: list[tuple[str, bytes]], source_name: str) -> dict[str, Any]:
        return dict(
            self._handle(
                lambda: self._client.post(
                    "/api/v1/scans",
                    files=[
                        ("files", (name, data, "application/octet-stream")) for name, data in files
                    ],
                    data={"source_name": source_name, "client": "dashboard"},
                )
            )
        )

    def sarif(self, scan_id: str) -> bytes:
        resp = self._client.get(f"/api/v1/scans/{scan_id}/report.sarif")
        if resp.is_error:
            raise DashboardApiError(resp.status_code, "http_error", "Report unavailable.")
        return resp.content
