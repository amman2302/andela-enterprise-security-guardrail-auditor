"""Scan aggregate: one audit run over a set of IaC files."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from auditor.domain._validation import require_aware, require_text
from auditor.domain.finding import Finding
from auditor.domain.risk import RiskAssessment
from auditor.domain.value_objects import ScanStatus

_TRIGGERS = frozenset({"cli", "api", "dashboard", "seed", "test"})


@dataclass(slots=True)
class Scan:
    """Aggregate root. Identity (``scan_id``) and ``created_at`` never change."""

    scan_id: str
    source_name: str
    triggered_by: str
    created_at: datetime
    status: ScanStatus = ScanStatus.PENDING
    policy_version: str = ""
    policy_digest: str = ""
    file_count: int = 0
    resource_count: int = 0
    findings: list[Finding] = field(default_factory=list)
    risk: RiskAssessment | None = None
    errors: list[str] = field(default_factory=list)
    unknown_count: int = 0
    started_at: datetime | None = None
    completed_at: datetime | None = None

    def __post_init__(self) -> None:
        require_text(self.scan_id, "scan_id", 64)
        require_text(self.source_name, "source_name", 256)
        if self.triggered_by not in _TRIGGERS:
            raise ValueError(f"triggered_by must be one of {sorted(_TRIGGERS)}")
        require_aware(self.created_at, "created_at")

    @classmethod
    def new(cls, *, scan_id: str, source_name: str, triggered_by: str, now: datetime) -> Scan:
        """Create a pending scan."""
        return cls(
            scan_id=scan_id, source_name=source_name, triggered_by=triggered_by, created_at=now
        )

    def start(self, now: datetime) -> None:
        """PENDING -> RUNNING."""
        self._require_status(ScanStatus.PENDING)
        self.started_at = require_aware(now, "started_at")
        self.status = ScanStatus.RUNNING

    def complete(
        self,
        *,
        now: datetime,
        file_count: int,
        resource_count: int,
        findings: Sequence[Finding],
        risk: RiskAssessment,
        policy_version: str,
        errors: Sequence[str] = (),
        policy_digest: str = "",
        unknown_count: int = 0,
    ) -> None:
        """RUNNING -> COMPLETED with results. Findings must belong to this scan."""
        self._require_status(ScanStatus.RUNNING)
        if file_count < 0 or resource_count < 0:
            raise ValueError("counts must be non-negative")
        foreign = [f.finding_id for f in findings if f.scan_id != self.scan_id]
        if foreign:
            raise ValueError("findings belong to a different scan")
        self.completed_at = require_aware(now, "completed_at")
        self.file_count, self.resource_count = file_count, resource_count
        self.findings, self.risk = list(findings), risk
        self.policy_version = policy_version
        self.policy_digest = policy_digest
        self.unknown_count = unknown_count
        self.errors = list(errors)
        self.status = ScanStatus.COMPLETED

    def fail(self, *, now: datetime, reason: str) -> None:
        """PENDING/RUNNING -> FAILED with a safe, user-facing reason."""
        if self.status in (ScanStatus.COMPLETED, ScanStatus.FAILED):
            raise ValueError(f"cannot fail a scan that is {self.status.value}")
        self.completed_at = require_aware(now, "completed_at")
        self.errors.append(require_text(reason, "reason", 2000))
        self.status = ScanStatus.FAILED

    def _require_status(self, expected: ScanStatus) -> None:
        if self.status is not expected:
            raise ValueError(f"scan is {self.status.value}, expected {expected.value}")
