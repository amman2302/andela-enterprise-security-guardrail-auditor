"""RiskScorer port: compute an explainable ``RiskAssessment`` from findings."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from auditor.domain.finding import Finding
from auditor.domain.resource import Resource
from auditor.domain.risk import RiskAssessment


class RiskScorer(Protocol):
    """Pluggable scoring strategy (default: weighted severity, see ADR-0007)."""

    def assess(
        self, findings: Sequence[Finding], resources: Sequence[Resource]
    ) -> RiskAssessment: ...
