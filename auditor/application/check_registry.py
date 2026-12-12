"""Registry of ``CheckPort`` implementations, keyed by check name."""

from __future__ import annotations

from collections.abc import Iterable

from auditor.ports.outbound.checks import CheckPort


class CheckRegistry:
    """Name -> check. Populated by the composition root; duplicate names are rejected."""

    def __init__(self, checks: Iterable[CheckPort] = ()) -> None:
        self._checks: dict[str, CheckPort] = {}
        for check in checks:
            self.register(check)

    def register(self, check: CheckPort) -> None:
        if not isinstance(check, CheckPort):
            raise TypeError(f"{check!r} does not implement CheckPort")
        if check.name in self._checks:
            raise ValueError(f"check '{check.name}' is already registered")
        self._checks[check.name] = check

    def get(self, name: str) -> CheckPort | None:
        return self._checks.get(name)

    def names(self) -> list[str]:
        return sorted(self._checks)

    def __contains__(self, name: object) -> bool:
        return name in self._checks

    def __len__(self) -> int:
        return len(self._checks)
