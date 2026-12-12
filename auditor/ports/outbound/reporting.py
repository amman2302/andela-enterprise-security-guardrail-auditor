"""ReportExporter port: render a scan as bytes in a given format."""

from __future__ import annotations

from typing import Protocol

from auditor.domain.scan import Scan


class ReportExporter(Protocol):
    """One exporter per format (json, csv, sarif, markdown)."""

    @property
    def format_name(self) -> str: ...

    @property
    def media_type(self) -> str: ...

    def export(self, scan: Scan) -> bytes: ...
