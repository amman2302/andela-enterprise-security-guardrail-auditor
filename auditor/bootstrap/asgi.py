"""ASGI entry point: ``uvicorn auditor.bootstrap.asgi:create_app --factory``.

Builds the services from settings (composition root) and hands them to the API adapter.
The database schema must exist (``python scripts/init_db.py``); start-up fails with a clear
message otherwise.
"""

from __future__ import annotations

from fastapi import FastAPI
from sqlalchemy import Engine, text

from auditor import __version__
from auditor.adapters.policy.yaml_policy_repository import YamlPolicyRepository
from auditor.adapters.reporting import SarifExporter
from auditor.api.app import create_app as create_api
from auditor.api.dependencies import ApiConfig, ApiServices
from auditor.api.uploads import UploadLimits
from auditor.application.policy_service import PolicyService
from auditor.application.report_service import ReportService
from auditor.bootstrap.container import (
    build_engine,
    build_query_service,
    build_scan_service,
    build_uow_factory,
)
from auditor.bootstrap.settings import Settings, load_settings


def _database_probe(engine: Engine) -> bool:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:  # noqa: BLE001
        return False


def build_api_services(settings: Settings, engine: Engine) -> ApiServices:
    uow = build_uow_factory(engine)
    return ApiServices(
        run_scan=build_scan_service(uow, settings=settings),
        queries=build_query_service(uow),
        reports=ReportService(uow, [SarifExporter(__version__)]),
        policies=PolicyService(YamlPolicyRepository(settings.policy_path)),
        database_ok=lambda: _database_probe(engine),
    )


def build_api_config(settings: Settings) -> ApiConfig:
    return ApiConfig(
        api_key=settings.api_key.get_secret_value() if settings.api_key else None,
        cors_origins=settings.cors_origin_list,
        upload_limits=UploadLimits(
            max_total_bytes=settings.max_upload_bytes, max_files=settings.max_files_per_scan
        ),
        version=__version__,
    )


def create_app(settings: Settings | None = None, engine: Engine | None = None) -> FastAPI:
    settings = settings or load_settings()
    engine = engine or build_engine(settings)  # checks the schema, never creates it
    return create_api(build_api_services(settings, engine), build_api_config(settings))
