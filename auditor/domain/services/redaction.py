"""Secret redaction for parsed attributes (pure, standard library only).

Applied by parsers before a ``Resource`` exists, so secret values never reach findings,
the database, logs or API responses. Redaction is deliberately *broad* (leak prevention);
each redaction is also recorded as a ``SecretHit`` carrying only non-sensitive metadata
(attribute path, detector kind, confidence, length, placeholder flag), so the
secret-detection check can apply its own *conservative* reporting criteria without ever
seeing the value. Unresolved references (``var.db_password``, ``!Ref DbPassword``) are not
secrets and are left untouched.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

REDACTED = "***REDACTED***"

_SECRET_KEY = re.compile(
    r"(password|passwd|passphrase|secret|token|api_?key|private_?key|access_?key|"
    r"credential|connection_?string)",
    re.IGNORECASE,
)
# Keys that mention a secret but hold references, names or settings, not secret material.
_REFERENCE_KEY = re.compile(
    r"(arn|_?id|_?ids|kms|name|names|length|rotation|template|version|type|policy|enabled|"
    r"units|validity|expiration|ttl|manage\w*)$",
    re.IGNORECASE,
)
# High-confidence value patterns (detected regardless of the key name).
_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
)
_PLACEHOLDER = re.compile(
    r"^(changeme|change[-_ ]?me|password|secret|example|dummy|test|todo|tbd|none|null|"
    r"x{3,}|\*{3,}|<[^>]*>|\{\{.*\}\}|\$\{.*\})$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class SecretHit:
    """Metadata about one redacted value. Never contains the value itself."""

    path: str
    kind: str  # "sensitive_key" or a value-pattern name such as "aws_access_key_id"
    confidence: str  # "high" (value pattern) or "medium" (sensitive key name)
    value_length: int
    placeholder: bool


def is_secret_key(key: str) -> bool:
    """True if an attribute name suggests secret material (and not a reference to it)."""
    return bool(_SECRET_KEY.search(key)) and not _REFERENCE_KEY.search(key)


def _join(path: str, key: str) -> str:
    return f"{path}.{key}" if path else key


def redact_with_report(value: Any, key: str = "", path: str = "") -> tuple[Any, list[SecretHit]]:
    """Return ``(redacted_copy, hits)``; the input is never mutated."""
    hits: list[SecretHit] = []
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            out[str(k)], sub = redact_with_report(v, str(k), _join(path, str(k)))
            hits.extend(sub)
        return out, hits
    if isinstance(value, list):
        items = []
        for i, v in enumerate(value):
            item, sub = redact_with_report(v, key, f"{path}[{i}]")
            items.append(item)
            hits.extend(sub)
        return items, hits
    if isinstance(value, str) and value and value != REDACTED:
        for kind, pattern in _VALUE_PATTERNS:
            if pattern.search(value):
                return REDACTED, [SecretHit(path, kind, "high", len(value), False)]
        if key and is_secret_key(key):
            placeholder = bool(_PLACEHOLDER.match(value.strip()))
            return REDACTED, [SecretHit(path, "sensitive_key", "medium", len(value), placeholder)]
    return value, hits


def redact(value: Any, key: str = "") -> Any:
    """Return a copy of ``value`` with secret strings replaced by ``REDACTED``."""
    return redact_with_report(value, key)[0]
