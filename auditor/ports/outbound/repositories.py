"""Persistence and policy-source ports.

The application layer depends only on these protocols and plain dataclasses. SQLAlchemy
sessions, engines and ORM models stay inside ``auditor.adapters.persistence``.

All writes happen inside a ``UnitOfWork``: nothing is visible to other readers until
``commit()``; leaving the ``with`` block without committing (or on an exception) rolls back.
Adapters raise ``RepositoryError`` (domain) for storage failures, never driver exceptions.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from types import TracebackType
from typing import Protocol, Self

from auditor.domain.finding import Finding
from auditor.domain.policy import Policy
from auditor.domain.scan import Scan
from auditor.domain.value_objects import ScanStatus, Severity

MAX_PAGE_SIZE = 1000


def _check_page(limit: int, offset: int) -> None:
    if not 1 <= limit <= MAX_PAGE_SIZE:
        raise ValueError(f"limit must be between 1 and {MAX_PAGE_SIZE}")
    if offset < 0:
        raise ValueError("offset must be >= 0")


@dataclass(frozen=True, slots=True)
class ScanFilter:
    """Scan history query, newest first."""

    source_name: str | None = None
    status: ScanStatus | None = None
    limit: int = 50
    offset: int = 0

    def __post_init__(self) -> None:
        _check_page(self.limit, self.offset)


@dataclass(frozen=True, slots=True)
class FindingFilter:
    """Finding query; every criterion is optional and criteria are combined with AND."""

    scan_id: str | None = None
    rule_ids: tuple[str, ...] = ()
    severities: tuple[Severity, ...] = ()
    min_severity: Severity | None = None
    provider: str | None = None
    resource_type: str | None = None
    source_file: str | None = None
    limit: int = 100
    offset: int = 0

    def __post_init__(self) -> None:
        _check_page(self.limit, self.offset)


@dataclass(frozen=True, slots=True)
class TrendPoint:
    """One completed scan on the risk trend line (oldest first)."""

    scan_id: str
    created_at: datetime
    source_name: str
    risk_score: int
    grade: str
    gate_passed: bool
    finding_count: int
    severity_counts: Mapping[Severity, int] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    """A stored, versioned copy of a policy, addressed by its content digest."""

    digest: str
    name: str
    version: str
    rule_count: int
    created_at: datetime


class PolicyRepository(Protocol):
    """Source of the active security baseline (YAML in the MVP).

    Raises ``PolicyValidationError`` if the source is malformed.
    """

    def load_policy(self) -> Policy: ...


class ScanRepository(Protocol):
    """Stores scan aggregates (header, counts, risk summary) for audit history."""

    def add(self, scan: Scan) -> None:
        """Create a scan record. Raises ``RepositoryError`` if the id already exists."""
        ...

    def update(self, scan: Scan) -> None:
        """Persist status/result changes of an existing scan."""
        ...

    def get(self, scan_id: str, *, include_findings: bool = True) -> Scan | None: ...

    def list(self, query: ScanFilter | None = None) -> Sequence[Scan]:
        """Scan headers (without findings), newest first."""
        ...

    def count(self, query: ScanFilter | None = None) -> int: ...

    def trends(self, *, source_name: str | None = None, limit: int = 30) -> Sequence[TrendPoint]:
        """The ``limit`` most recent COMPLETED scans, returned oldest first."""
        ...


class FindingsRepository(Protocol):
    """Stores and queries findings belonging to scans."""

    def add_many(self, scan_id: str, findings: Sequence[Finding]) -> None:
        """Raises ``RepositoryError`` if the scan does not exist or a finding is foreign."""
        ...

    def list(self, query: FindingFilter | None = None) -> Sequence[Finding]:
        """Findings sorted by severity (highest first), rule id, file and line."""
        ...

    def count(self, query: FindingFilter | None = None) -> int: ...


class PolicySnapshotRepository(Protocol):
    """Versioned policy snapshots, so every scan can be traced to the exact rules used."""

    def save(self, policy: Policy) -> PolicySnapshot:
        """Store the policy if its digest is new; idempotent."""
        ...

    def get(self, digest: str) -> Policy | None: ...

    def list(self) -> Sequence[PolicySnapshot]: ...


class UnitOfWork(Protocol):
    """Transaction boundary grouping the repositories."""

    @property
    def scans(self) -> ScanRepository: ...

    @property
    def findings(self) -> FindingsRepository: ...

    @property
    def policies(self) -> PolicySnapshotRepository: ...

    def __enter__(self) -> Self: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...

    def commit(self) -> None: ...

    def rollback(self) -> None: ...


UnitOfWorkFactory = Callable[[], UnitOfWork]
