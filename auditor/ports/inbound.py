"""Inbound (driving) ports: use-case interfaces.

Commands and results are plain dataclasses so FastAPI/Typer can map their own schemas
onto them without the core knowing about Pydantic.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from auditor.domain.evaluation import EvaluationResult
from auditor.domain.finding import Finding
from auditor.domain.policy import Policy, Rule
from auditor.domain.resource import Resource
from auditor.domain.scan import Scan
from auditor.domain.value_objects import Severity


@dataclass(frozen=True, slots=True)
class ScanCommand:
    """Request to scan files that already passed input validation.

    ``root`` (optional) makes ``Resource.source_file`` relative and therefore stable
    across machines.
    """

    source_name: str
    paths: Sequence[Path]
    root: Path | None = None
    triggered_by: str = "api"
    persist: bool = True


@dataclass(frozen=True, slots=True)
class ScanQuery:
    """Filters for listing scans."""

    limit: int = 50
    offset: int = 0


class EvaluatePolicyUseCase(Protocol):
    """Evaluate a validated policy against parsed resources (no I/O, no persistence)."""

    def evaluate(
        self, policy: Policy, resources: Sequence[Resource], *, scan_id: str
    ) -> EvaluationResult: ...


class RunScanUseCase(Protocol):
    """Parse, normalise, evaluate, score and (optionally) persist a scan."""

    def execute(self, command: ScanCommand) -> Scan: ...


class GetScanUseCase(Protocol):
    """Fetch one scan with its findings and risk assessment."""

    def execute(self, scan_id: str) -> Scan: ...


class ListScansUseCase(Protocol):
    """Page through scan history."""

    def execute(self, query: ScanQuery) -> Sequence[Scan]: ...


class ListFindingsUseCase(Protocol):
    """Findings for a scan, optionally filtered by minimum severity."""

    def execute(self, scan_id: str, min_severity: Severity | None = None) -> Sequence[Finding]: ...


class ListRulesUseCase(Protocol):
    """Expose the active baseline."""

    def execute(self) -> Sequence[Rule]: ...


class ExportReportUseCase(Protocol):
    """Render a scan with a named exporter (json, csv, sarif, markdown)."""

    def execute(self, scan_id: str, fmt: str) -> tuple[bytes, str]: ...
