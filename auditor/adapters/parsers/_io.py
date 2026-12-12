"""Safe file reading shared by parser adapters."""

from __future__ import annotations

from pathlib import Path

from auditor.domain.errors import ParseError

DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB per IaC file is generous for hand-written IaC
SNIFF_BYTES = 128 * 1024


def display_name_for(path: Path, display_name: str | None) -> str:
    """Name recorded on resources and errors (forward slashes on every OS)."""
    return display_name if display_name else path.as_posix()


def read_text(path: Path, display: str, max_bytes: int) -> str:
    """Read a UTF-8 text file with size and binary checks.

    Raises:
        ParseError: with a safe message; file contents are never included.
    """
    try:
        if not path.is_file():
            raise ParseError(
                display, "Path is not a regular file.", "Pass a .tf, .yaml, .yml or .json file."
            )
        size = path.stat().st_size
    except FileNotFoundError:
        raise ParseError(display, "File not found.", "Check the path and try again.") from None
    except OSError:
        raise ParseError(display, "File could not be read.", "Check file permissions.") from None
    if size > max_bytes:
        raise ParseError(
            display,
            f"File is {size} bytes; the limit is {max_bytes} bytes.",
            "Split the template into smaller files or raise the size limit.",
        )
    try:
        data = path.read_bytes()
    except OSError:
        raise ParseError(display, "File could not be read.", "Check file permissions.") from None
    if len(data) > max_bytes:  # file grew between stat and read
        raise ParseError(
            display,
            f"File exceeds the {max_bytes}-byte limit.",
            "Split the template into smaller files or raise the size limit.",
        )
    if b"\x00" in data:
        raise ParseError(
            display, "File appears to be binary, not text.", "Only text IaC files can be scanned."
        )
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        line = data[: exc.start].count(b"\n") + 1
        raise ParseError(
            display, "File is not valid UTF-8.", "Re-save the file as UTF-8.", line=line
        ) from None


def sniff(path: Path) -> str:
    """First bytes of a file as text for format detection; empty string on any error."""
    try:
        with path.open("rb") as handle:
            return handle.read(SNIFF_BYTES).decode("utf-8", errors="ignore")
    except OSError:
        return ""
