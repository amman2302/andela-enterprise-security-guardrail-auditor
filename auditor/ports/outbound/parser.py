"""ParserPort: turn one IaC file into normalised domain ``Resource`` objects.

A parser owns one format (Terraform HCL, CloudFormation YAML, CloudFormation JSON). It
reads the file safely, maps native types to the normalised convention
(``auditor.domain.resource_types``), redacts secrets and keeps source metadata.
Parsers raise ``auditor.domain.errors.ParseError`` with a safe, actionable message.

Adding a format = new adapter + registration in the composition root. The domain and the
use cases do not change.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from auditor.domain.resource import Resource
from auditor.domain.value_objects import IaCFormat


@runtime_checkable
class ParserPort(Protocol):
    """Format parser contract."""

    @property
    def format(self) -> IaCFormat:
        """The format this parser produces resources for."""
        ...

    def supports(self, path: Path) -> bool:
        """Cheap check by extension and, where needed, content sniffing. Never raises."""
        ...

    def parse(self, path: Path, *, display_name: str | None = None) -> list[Resource]:
        """Parse ``path``. ``display_name`` (e.g. a path relative to the scan root) is
        recorded as ``Resource.source_file``; defaults to the path as given.

        Raises:
            ParseError: the file is too large, not UTF-8, malformed or unsafe.
        """
        ...
