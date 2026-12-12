"""Results of evaluating a policy against resources."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum

from auditor.domain.finding import EvidenceValue, Finding
from auditor.domain.resource import Resource


class CheckOutcome(StrEnum):
    """Outcome of one check against one target."""

    FAIL = "fail"
    UNKNOWN = "unknown"  # value cannot be determined statically (var.x, !Ref, ...)


class CheckScope(StrEnum):
    """RESOURCE checks judge each target; SCAN checks may also judge absence."""

    RESOURCE = "resource"
    SCAN = "scan"


@dataclass(frozen=True, slots=True)
class CheckResult:
    """A non-passing result returned by a check. ``resource=None`` means scan-scoped."""

    outcome: CheckOutcome
    resource: Resource | None
    message: str
    evidence: Mapping[str, EvidenceValue] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class EvaluationContext:
    """Everything a check may look at: all resources of the scan (read-only)."""

    resources: Sequence[Resource]

    def of_type(self, resource_type: str) -> list[Resource]:
        return [r for r in self.resources if r.resource_type == resource_type]


@dataclass(frozen=True, slots=True)
class UnknownResult:
    """A rule that could not be decided for a resource; reported, not counted as a finding."""

    rule_id: str
    resource_id: str | None
    resource_address: str
    source_file: str
    reason: str


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    """Findings plus transparency data about what was (not) evaluated."""

    findings: tuple[Finding, ...]
    unknowns: tuple[UnknownResult, ...] = ()
    errors: tuple[str, ...] = ()
    rules_evaluated: tuple[str, ...] = ()
    rules_skipped_disabled: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
