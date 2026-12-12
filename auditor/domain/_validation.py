"""Small validation helpers for domain entities (internal to the domain package)."""

from __future__ import annotations

import re
from datetime import datetime

_IDENTIFIER = re.compile(r"^[a-z][a-z0-9_]*$")


def require_text(value: object, field: str, max_length: int = 1024) -> str:
    """Return ``value`` if it is a non-blank string within ``max_length``, else raise."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    if len(value) > max_length:
        raise ValueError(f"{field} must be at most {max_length} characters")
    return value


def require_identifier(value: object, field: str) -> str:
    """Lower-snake-case identifier such as ``aws_s3_bucket``."""
    text = require_text(value, field, 128)
    if not _IDENTIFIER.match(text):
        raise ValueError(f"{field} must be lower_snake_case (got {text!r})")
    return text


def require_aware(value: object, field: str) -> datetime:
    """Timezone-aware datetime (naive timestamps are ambiguous in audit history)."""
    if not isinstance(value, datetime):
        raise TypeError(f"{field} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must be timezone-aware (use UTC)")
    return value


def require_optional_line(value: object, field: str) -> int | None:
    """``None`` (unknown) or a 1-based line number. Never invent line numbers."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{field} must be None or an integer >= 1")
    return value
