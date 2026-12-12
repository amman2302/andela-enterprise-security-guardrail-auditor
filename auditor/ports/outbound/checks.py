"""CheckPort: a registered Python implementation behind a rule's ``check.name``.

Checks hold all provider/resource-specific logic. The engine only selects targets by the
rule's provider/resource_type, calls ``run`` and turns results into findings, so it never
branches on providers. Checks must be pure: no I/O, no network, never modify IaC files.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol, runtime_checkable

from auditor.domain.evaluation import CheckResult, CheckScope, EvaluationContext
from auditor.domain.resource import Resource


@runtime_checkable
class CheckPort(Protocol):
    """Contract for check implementations."""

    @property
    def name(self) -> str:
        """Unique lower_snake_case name referenced from YAML (``check.name``)."""
        ...

    @property
    def scope(self) -> CheckScope:
        """RESOURCE: called only when targets exist. SCAN: always called (absence checks)."""
        ...

    @property
    def description(self) -> str: ...

    def validate_parameters(self, parameters: Mapping[str, Any]) -> None:
        """Raise ``ValueError`` with an actionable message for bad/unknown parameters."""
        ...

    def run(
        self,
        targets: Sequence[Resource],
        context: EvaluationContext,
        parameters: Mapping[str, Any],
    ) -> list[CheckResult]:
        """Return FAIL/UNKNOWN results only; anything not returned passed."""
        ...
