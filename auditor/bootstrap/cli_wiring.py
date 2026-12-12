"""Composition for the CLI: an in-process, non-persisting scan service with an optional gate
override, plus the local report exporters. Keeps adapter classes out of ``auditor.cli``."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from pathlib import Path

from auditor import __version__
from auditor.adapters.policy.yaml_policy_repository import YamlPolicyRepository
from auditor.adapters.reporting import SarifExporter
from auditor.adapters.scoring import WeightedSeverityScorer
from auditor.adapters.system import UtcClock, Uuid4Generator
from auditor.application.scan_service import ScanService
from auditor.bootstrap.container import (
    DEFAULT_POLICY_PATH,
    build_parser_registry,
    build_policy_engine,
    load_scoring,
)
from auditor.domain.risk import GateConfig
from auditor.ports.outbound.reporting import ReportExporter

GateOverride = Callable[[GateConfig], GateConfig]


def configured_gate(scoring_path: Path | None = None) -> GateConfig:
    return load_scoring(scoring_path).gate


def build_local_scan_service(
    *,
    gate_override: GateOverride | None = None,
    policy_path: Path | None = None,
    scoring_path: Path | None = None,
) -> ScanService:
    """Scan service for ``guardrail scan``: runs fully offline and never persists."""
    scoring = load_scoring(scoring_path)
    if gate_override is not None:
        scoring = dataclasses.replace(scoring, gate=gate_override(scoring.gate))
    clock = UtcClock()
    return ScanService(
        parsers=build_parser_registry(),
        policies=YamlPolicyRepository(policy_path or DEFAULT_POLICY_PATH),
        engine=build_policy_engine(clock),
        scorer=WeightedSeverityScorer(scoring),
        clock=clock,
        ids=Uuid4Generator(),
        uow_factory=None,
    )


def build_exporters() -> dict[str, ReportExporter]:
    exporters: list[ReportExporter] = [SarifExporter(__version__)]
    return {e.format_name: e for e in exporters}
