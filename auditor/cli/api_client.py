"""Thin httpx client used by ``guardrail push``: talks to the REST API only.

``push`` collects supported IaC files under the given paths (skipping hidden directories) and
uploads them as one multipart request to ``POST /api/v1/scans``, so results land in the shared
history and dashboard. Validation, scanning and storage all happen server-side.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

SUPPORTED = (".tf", ".yaml", ".yml", ".json", ".zip")
DEFAULT_API_URL = "http://127.0.0.1:8000"


class ApiClientError(Exception):
    """API call failed. ``code``/``message`` come from the structured error body."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{message} ({status} {code})")
        self.status, self.code, self.message = status, code, message


@dataclass(frozen=True, slots=True)
class PushFile:
    upload_name: str
    path: Path


def collect_files(paths: Iterable[Path]) -> list[PushFile]:
    """Supported files under ``paths`` (hidden directories and symlinks skipped).

    Nested paths are flattened into the upload name (``mod/b.yaml`` -> ``mod__b.yaml``) because
    the API accepts plain file names; upload a ``.zip`` to keep the directory structure.
    """
    out: list[PushFile] = []
    for root in paths:
        if root.is_file():
            if root.suffix.lower() in SUPPORTED:
                out.append(PushFile(root.name, root))
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            for name in sorted(filenames):
                path = Path(dirpath) / name
                if path.suffix.lower() in SUPPORTED and not path.is_symlink():
                    rel = path.relative_to(root).as_posix().replace("/", "__")
                    out.append(PushFile(rel, path))
    return out


class AuditorApiClient:
    def __init__(
        self,
        base_url: str = DEFAULT_API_URL,
        api_key: str | None = None,
        timeout: float = 60.0,
        client: httpx.Client | None = None,
    ) -> None:
        headers = {"X-API-Key": api_key} if api_key else {}
        self._owns_client = client is None
        self._client = client or httpx.Client(base_url=base_url, timeout=timeout)
        self._client.headers.update(headers)

    def close(self) -> None:
        if self._owns_client:  # never close a client that was injected
            self._client.close()

    def _call(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        try:
            resp = self._client.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            raise ApiClientError(
                0, "connection_error", f"Could not reach the API: {type(exc).__name__}."
            ) from None
        if resp.is_error:
            try:
                err = resp.json()["error"]
                raise ApiClientError(resp.status_code, str(err["code"]), str(err["message"]))
            except (ValueError, KeyError, TypeError):
                raise ApiClientError(
                    resp.status_code, "http_error", f"API returned HTTP {resp.status_code}."
                ) from None
        return resp

    def push(self, paths: Iterable[Path], source_name: str) -> dict[str, Any]:
        files = collect_files(paths)
        if not files:
            raise ApiClientError(0, "no_files", "No .tf/.yaml/.yml/.json/.zip files found.")
        handles = [(f.upload_name, f.path.open("rb")) for f in files]
        try:
            resp = self._call(
                "POST",
                "/api/v1/scans",
                files=[("files", (name, fh, "application/octet-stream")) for name, fh in handles],
                data={"source_name": source_name, "client": "cli"},
            )
        finally:
            for _, fh in handles:
                fh.close()
        result: dict[str, Any] = resp.json()
        return result

    def get_scan(self, scan_id: str) -> dict[str, Any]:
        result: dict[str, Any] = self._call("GET", f"/api/v1/scans/{scan_id}").json()
        return result

    def sarif(self, scan_id: str) -> bytes:
        return self._call("GET", f"/api/v1/scans/{scan_id}/report.sarif").content
