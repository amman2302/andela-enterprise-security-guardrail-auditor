"""Use cases on top of the repository ports, the seed command and settings."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from auditor.adapters.system import FixedClock
from auditor.application.query_service import QueryService
from auditor.application.scan_service import ScanService
from auditor.bootstrap.container import (
    build_parser_registry,
    build_policy_engine,
    build_risk_scorer,
)
from auditor.bootstrap.seed import SEED_PLAN, seed
from auditor.bootstrap.settings import Settings
from auditor.domain.errors import PolicyValidationError
from auditor.domain.value_objects import ScanStatus
from auditor.ports.inbound import ScanCommand
from auditor.ports.outbound.repositories import ScanFilter

from .conftest import NOW, ROOT, SAMPLES, SeqIds


def test_application_layer_does_not_touch_sqlalchemy():
    for name in ("scan_service.py", "query_service.py"):
        tree = ast.parse((ROOT / "auditor" / "application" / name).read_text(encoding="utf-8"))
        modules = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        modules |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not {m for m in modules if m.startswith(("sqlalchemy", "auditor.adapters"))}


def test_parse_errors_are_recorded_and_other_files_still_scanned(uow, tmp_path):
    bad = tmp_path / "broken.tf"
    bad.write_text('resource "aws_s3_bucket" "x" {\n  bucket = \n', encoding="utf-8")
    service = ScanService(
        parsers=build_parser_registry(),
        policies=_Policies(),
        engine=build_policy_engine(FixedClock(NOW)),
        scorer=build_risk_scorer(),
        clock=FixedClock(NOW),
        ids=SeqIds("scan_pe"),
        uow_factory=uow,
    )
    scan = service.execute(
        ScanCommand(
            source_name="x", paths=[bad, SAMPLES / "terraform/insecure.tf"], triggered_by="test"
        )
    )
    assert scan.status is ScanStatus.COMPLETED and len(scan.findings) == 12
    assert len(scan.errors) == 1 and "broken.tf" in scan.errors[0]
    assert QueryService(uow).get_scan("scan_pe").errors == scan.errors


class _Policies:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail

    def load_policy(self):
        if self.fail:
            raise PolicyValidationError("Rule X-Y-1: unknown check 'nope'.")
        from auditor.bootstrap.container import load_policy

        return load_policy()


def test_invalid_policy_persists_a_failed_scan(uow):
    service = ScanService(
        parsers=build_parser_registry(),
        policies=_Policies(fail=True),
        engine=build_policy_engine(),
        scorer=build_risk_scorer(),
        clock=FixedClock(NOW),
        ids=SeqIds("scan_f"),
        uow_factory=uow,
    )
    scan = service.execute(
        ScanCommand(source_name="x", paths=[SAMPLES / "terraform/secure.tf"], triggered_by="test")
    )
    assert scan.status is ScanStatus.FAILED
    stored = QueryService(uow).get_scan("scan_f")
    assert stored.status is ScanStatus.FAILED and stored.risk is None
    assert "unknown check" in stored.errors[0]


def test_seed_stores_history_for_trends_and_is_idempotent(engine, uow):
    results = seed(Settings(_env_file=None), now=NOW, engine=engine)
    assert len(results) == len(SEED_PLAN) == 7 and all(r.created for r in results)
    q = QueryService(uow)
    trend = q.trends()
    assert [p.risk_score for p in trend] == [87, 87, 98, 87, 87, 0, 0]
    assert trend[0].created_at < trend[-1].created_at
    assert [p.risk_score for p in q.trends(source_name="terraform-app")] == [87, 87, 0]
    again = seed(Settings(_env_file=None), now=NOW, engine=engine)
    assert not any(r.created for r in again)
    assert [r.risk_score for r in again] == [r.risk_score for r in results]
    assert [r.findings for r in again] == [r.findings for r in results]
    scans, total = q.list_scans(ScanFilter(limit=100))
    assert total == 7 and {s.triggered_by for s in scans} == {"seed"}


def test_settings_database_url(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("AUDITOR_DATABASE_URL", raising=False)
    assert Settings(_env_file=None).database_url == "sqlite:///./auditor.db"
    monkeypatch.setenv("AUDITOR_DATABASE_URL", "sqlite:///b.db")
    assert Settings(_env_file=None).database_url == "sqlite:///b.db"
    monkeypatch.setenv("DATABASE_URL", "sqlite:///a.db")
    assert Settings(_env_file=None).database_url == "sqlite:///a.db"


def test_importing_persistence_has_no_side_effects(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    import importlib

    import auditor.adapters.persistence as persistence
    import auditor.bootstrap.container as container

    importlib.reload(persistence)
    importlib.reload(container)
    assert list(Path(tmp_path).iterdir()) == []


@pytest.mark.parametrize("plan_item", SEED_PLAN)
def test_seed_plan_targets_exist(plan_item):
    for target in plan_item.targets:
        assert (SAMPLES / target).exists()
