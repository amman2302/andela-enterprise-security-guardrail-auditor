"""Parser registry: chooses a ``ParserPort`` per file by extension and content.

Lives in the application layer because it depends only on the port. Concrete parsers are
registered by the composition root, in priority order; the first parser whose
``supports(path)`` returns True wins.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path

from auditor.domain.errors import UnsupportedFormatError
from auditor.domain.resource import Resource
from auditor.ports.outbound.parser import ParserPort

# Directories never worth scanning (tool caches, VCS metadata, virtualenvs).
_SKIP_DIRS = frozenset(
    {".git", ".terraform", ".venv", "venv", "node_modules", "__pycache__", ".idea", ".vscode"}
)


class ParserRegistry:
    """Ordered collection of parsers."""

    def __init__(self, parsers: Iterable[ParserPort]) -> None:
        self._parsers: tuple[ParserPort, ...] = tuple(parsers)
        if not self._parsers:
            raise ValueError("ParserRegistry needs at least one parser")

    @property
    def parsers(self) -> Sequence[ParserPort]:
        """Registered parsers in priority order."""
        return self._parsers

    def parser_for(self, path: Path) -> ParserPort | None:
        """First parser that supports ``path``, or None."""
        return next((p for p in self._parsers if p.supports(path)), None)

    def parse(self, path: Path, *, display_name: str | None = None) -> list[Resource]:
        """Parse one file with the matching parser.

        Raises:
            UnsupportedFormatError: no parser accepts the file.
            ParseError: the chosen parser rejected the content.
        """
        parser = self.parser_for(path)
        if parser is None:
            raise UnsupportedFormatError(display_name or path.name)
        return parser.parse(path, display_name=display_name)

    def discover(self, root: Path) -> Iterator[Path]:
        """Yield supported files under ``root`` (a file or a directory), sorted, skipping
        tool/VCS directories and symlinks (to avoid escaping the scan root)."""
        if root.is_file():
            if self.parser_for(root) is not None:
                yield root
            return
        for path in sorted(root.rglob("*")):
            rel_parts = path.relative_to(root).parts
            if any(part in _SKIP_DIRS for part in rel_parts) or path.is_symlink():
                continue
            if path.is_file() and self.parser_for(path) is not None:
                yield path
