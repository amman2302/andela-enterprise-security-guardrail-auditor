"""System adapters: ``UtcClock``, ``FixedClock`` (tests/seeding) and ``Uuid4Generator``."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime


class UtcClock:
    """Current time in UTC."""

    def now(self) -> datetime:
        return datetime.now(UTC)


class FixedClock:
    """Deterministic clock for tests and reproducible runs."""

    def __init__(self, at: datetime) -> None:
        if at.tzinfo is None:
            raise ValueError("FixedClock needs a timezone-aware datetime")
        self._at = at

    def now(self) -> datetime:
        return self._at


class Uuid4Generator:
    """Random, collision-resistant identifiers with a readable prefix."""

    def __init__(self, prefix: str = "scan_") -> None:
        self._prefix = prefix

    def new_id(self) -> str:
        return self._prefix + uuid.uuid4().hex
