"""Isolated in-memory SQLite per test: a fresh engine, schema and unit-of-work factory."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import Engine

from auditor.adapters.persistence import (
    create_db_engine,
    init_schema,
    make_session_factory,
    unit_of_work_factory,
)
from auditor.adapters.system import FixedClock
from auditor.bootstrap.container import build_scan_service
from auditor.bootstrap.settings import Settings
from auditor.ports.inbound import ScanCommand

ROOT = Path(__file__).resolve().parents[3]
SAMPLES = ROOT / "samples"
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
MEMORY_URL = "sqlite+pysqlite:///:memory:"


@pytest.fixture
def engine() -> Iterator[Engine]:
    eng = create_db_engine(MEMORY_URL)
    init_schema(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session_factory(engine):
    return make_session_factory(engine)


@pytest.fixture
def uow(session_factory):
    return unit_of_work_factory(session_factory, FixedClock(NOW))


class SeqIds:
    def __init__(self, *ids: str) -> None:
        self._ids = list(ids)

    def new_id(self) -> str:
        return self._ids.pop(0)


@pytest.fixture
def run_scan(uow):
    """``run_scan(scan_id, *relative_sample_paths, at=NOW, source='app', persist=True)``."""

    def _run(scan_id, *paths, at=NOW, source="app", persist=True):
        clock = FixedClock(at)
        service = build_scan_service(
            uow, settings=Settings(_env_file=None), clock=clock, ids=SeqIds(scan_id)
        )
        return service.execute(
            ScanCommand(
                source_name=source,
                paths=[SAMPLES / p for p in paths],
                root=SAMPLES,
                triggered_by="test",
                persist=persist,
            )
        )

    return _run
