"""Small system ports that keep use cases deterministic and testable."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol


class Clock(Protocol):
    """Current UTC time."""

    def now(self) -> datetime: ...


class IdGenerator(Protocol):
    """New unique identifiers (UUID4 by default)."""

    def new_id(self) -> str: ...
