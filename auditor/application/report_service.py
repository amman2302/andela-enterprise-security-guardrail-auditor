"""ExportReport use case: look up a scan and delegate to the matching ReportExporter."""

from __future__ import annotations

from collections.abc import Iterable

from auditor.domain.errors import ScanNotFoundError
from auditor.ports.outbound.reporting import ReportExporter
from auditor.ports.outbound.repositories import UnitOfWorkFactory


class UnknownReportFormatError(ValueError):
    """No exporter is registered for the requested format."""


class ReportService:
    """Implements ``ExportReportUseCase``."""

    def __init__(self, uow_factory: UnitOfWorkFactory, exporters: Iterable[ReportExporter]) -> None:
        self._uow = uow_factory
        self._exporters = {e.format_name: e for e in exporters}

    @property
    def formats(self) -> list[str]:
        return sorted(self._exporters)

    def execute(self, scan_id: str, fmt: str) -> tuple[bytes, str]:
        exporter = self._exporters.get(fmt)
        if exporter is None:
            raise UnknownReportFormatError(f"Unknown report format '{fmt}'.")
        with self._uow() as uow:
            scan = uow.scans.get(scan_id)
        if scan is None:
            raise ScanNotFoundError(scan_id)
        return exporter.export(scan), exporter.media_type
