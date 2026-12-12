"""Shared helpers for policy-engine tests: parse IaC text and evaluate the baseline."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from auditor.adapters.system import FixedClock
from auditor.application.policy_engine import PolicyEngine
from auditor.bootstrap.container import build_check_registry, build_parser_registry, load_policy
from auditor.domain.evaluation import EvaluationResult
from auditor.domain.policy import Policy

ROOT = Path(__file__).resolve().parents[3]
RULE_FIXTURES = ROOT / "tests" / "fixtures" / "rules"
SAMPLES = ROOT / "samples"
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
CFN_HEADER = 'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n'


@pytest.fixture(scope="session")
def baseline() -> Policy:
    return load_policy()


@pytest.fixture(scope="session")
def engine() -> PolicyEngine:
    return PolicyEngine(build_check_registry(), FixedClock(NOW))


@pytest.fixture
def scan(engine, baseline, tmp_path):
    """``scan(text, suffix)`` -> EvaluationResult of the baseline against one IaC file."""
    parsers = build_parser_registry()

    def _scan(text: str, suffix: str = ".tf", policy: Policy | None = None) -> EvaluationResult:
        path = tmp_path / f"main{suffix}"
        path.write_text(text, encoding="utf-8")
        resources = parsers.parse(path, display_name=path.name)
        return engine.evaluate(policy or baseline, resources, scan_id="scan_test")

    return _scan


def rule_ids(result: EvaluationResult) -> set[str]:
    return {f.rule_id for f in result.findings}
