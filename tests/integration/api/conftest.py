"""TestClient fixtures: the real app wired by the composition root on in-memory SQLite."""

from __future__ import annotations

import dataclasses
import io
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from auditor.adapters.persistence import create_db_engine, init_schema
from auditor.api.app import create_app as create_api
from auditor.bootstrap.asgi import build_api_config, build_api_services, create_app
from auditor.bootstrap.settings import Settings

ROOT = Path(__file__).resolve().parents[3]
SAMPLES = ROOT / "samples"
TEST_KEY = "test-key-0123456789abcdef"


def sample(rel: str) -> bytes:
    return (SAMPLES / rel).read_bytes()


def make_zip(entries: dict[str, bytes], symlinks: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        for name, target in (symlinks or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o120777 << 16
            zf.writestr(info, target)
    return buf.getvalue()


@pytest.fixture
def engine():
    eng = create_db_engine("sqlite+pysqlite:///:memory:")
    init_schema(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def settings() -> Settings:
    return Settings(_env_file=None, AUDITOR_API_KEY=None)


@pytest.fixture
def client(settings, engine) -> Iterator[TestClient]:
    with TestClient(create_app(settings, engine)) as c:
        yield c


@pytest.fixture
def make_client(settings, engine):
    """Build a client with modified config/services: make_client(config=..., services=...)."""

    def _make(**changes) -> TestClient:
        services = build_api_services(settings, engine)
        config = build_api_config(settings)
        services = dataclasses.replace(services, **changes.pop("services", {}))
        config = dataclasses.replace(config, **changes.pop("config", {}))
        return TestClient(create_api(services, config), raise_server_exceptions=False)

    return _make


@pytest.fixture
def upload(client):
    """upload(("name", bytes), ..., source_name=...) -> response."""

    def _upload(*files, source_name="test-app", client_name="api", c=None):
        return (c or client).post(
            "/api/v1/scans",
            files=[("files", (name, data, "application/octet-stream")) for name, data in files],
            data={"source_name": source_name, "client": client_name},
        )

    return _upload
