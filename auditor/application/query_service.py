"""Read-side use cases over the repository ports: scans, findings, trends, policy snapshots."""

from __future__ import annotations

from collections.abc import Sequence

from auditor.domain.errors import ScanNotFoundError
from auditor.domain.finding import Finding
from auditor.domain.policy import Policy
from auditor.domain.scan import Scan
from auditor.ports.outbound.repositories import (
    FindingFilter,
    ScanFilter,
    TrendPoint,
    UnitOfWorkFactory,
)


class QueryService:
    """Implements GetScan, ListScans, ListFindings and trend queries."""

    def __init__(self, uow_factory: UnitOfWorkFactory) -> None:
        self._uow = uow_factory

    def get_scan(self, scan_id: str, *, include_findings: bool = True) -> Scan:
        with self._uow() as uow:
            scan = uow.scans.get(scan_id, include_findings=include_findings)
        if scan is None:
            raise ScanNotFoundError(scan_id)
        return scan

    def list_scans(self, query: ScanFilter | None = None) -> tuple[Sequence[Scan], int]:
        query = query or ScanFilter()
        with self._uow() as uow:
            return uow.scans.list(query), uow.scans.count(query)

    def list_findings(self, query: FindingFilter) -> tuple[Sequence[Finding], int]:
        with self._uow() as uow:
            if (
                query.scan_id is not None
                and uow.scans.get(query.scan_id, include_findings=False) is None
            ):
                raise ScanNotFoundError(query.scan_id)
            return uow.findings.list(query), uow.findings.count(query)

    def trends(self, *, source_name: str | None = None, limit: int = 30) -> Sequence[TrendPoint]:
        with self._uow() as uow:
            return uow.scans.trends(source_name=source_name, limit=limit)

    def policy_snapshot(self, digest: str) -> Policy | None:
        with self._uow() as uow:
            return uow.policies.get(digest)
