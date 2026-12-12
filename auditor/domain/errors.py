"""Domain-level exceptions. Adapters map them to HTTP codes or CLI exit codes.

Messages are safe to show to users: they name the file (as given), an optional
line/column and a reason, plus a hint on how to fix it. They never echo file contents,
so a secret on a broken line cannot leak through an error message or a log.
"""

from __future__ import annotations


class AuditorError(Exception):
    """Base class for all auditor errors."""


class InputValidationError(AuditorError):
    """Input rejected by size, type, path or content checks."""


class UnsupportedFormatError(AuditorError):
    """No parser accepts the given file."""

    def __init__(self, file: str) -> None:
        self.file = file
        super().__init__(
            f"Unsupported file '{file}'. Hint: supported inputs are Terraform (.tf) and "
            "CloudFormation templates (.yaml, .yml, .json) that declare "
            "'AWSTemplateFormatVersion' or a 'Resources' section with 'AWS::' types."
        )


class ParseError(AuditorError):
    """A file could not be parsed safely.

    Attributes are structured so the API can return them as JSON.
    """

    def __init__(
        self,
        file: str,
        reason: str,
        hint: str = "",
        line: int | None = None,
        column: int | None = None,
    ) -> None:
        self.file, self.reason, self.hint = file, reason, hint
        self.line, self.column = line, column
        where = ""
        if line is not None:
            where = f" (line {line}" + (f", column {column}" if column is not None else "") + ")"
        message = f"Could not parse '{file}'{where}: {reason}"
        if hint:
            message += f" Hint: {hint}"
        super().__init__(message)

    def to_dict(self) -> dict[str, object]:
        """Structured, user-safe representation."""
        return {
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "reason": self.reason,
            "hint": self.hint,
        }


class PolicyValidationError(AuditorError):
    """A rule file is malformed or uses an unknown operator."""


class ScanNotFoundError(AuditorError):
    """Requested scan does not exist."""


class RepositoryError(AuditorError):
    """Storage failed (constraint violation, unavailable database, schema mismatch).

    Messages are safe to show: they never include SQL, parameters or driver details.
    """
