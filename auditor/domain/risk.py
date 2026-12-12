"""Risk scoring model: configuration and the explainable assessment it produces.

The risk score is a **prioritisation indicator**: a bounded, deterministic summary of the
severity-weighted findings of one scan. It is not a compliance percentage, a probability of
breach, or proof that infrastructure is secure (see ADR-0007 and docs/LIMITATIONS.md).

Formula (ADR-0007)::

    weighted_sum = sum(weight[finding.severity] for finding in findings)
    risk_score   = round_half_up(100 * (1 - exp(-weighted_sum / K)))   # 0..100

Zero findings always give score 0 and the first grade (A).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from auditor.domain.value_objects import Severity

GRADES = ("A", "B", "C", "D", "F")
METHOD = "weighted-severity-v2"


def bounded_score(weighted_sum: float, k: float) -> int:
    """``round_half_up(100 * (1 - exp(-weighted_sum / k)))`` clamped to 0..100."""
    if k <= 0 or not math.isfinite(k):
        raise ValueError("K must be a positive finite number")
    if weighted_sum < 0 or math.isnan(weighted_sum):
        raise ValueError("weighted_sum must be non-negative")
    raw = 100.0 * (1.0 - math.exp(-weighted_sum / k))
    return max(0, min(100, math.floor(raw + 0.5)))


@dataclass(frozen=True, slots=True)
class GradeBand:
    """A score at or below ``max_score`` (and above the previous band) gets ``grade``."""

    grade: str
    max_score: int

    def __post_init__(self) -> None:
        if self.grade not in GRADES:
            raise ValueError(f"grade must be one of {GRADES}")
        if not 0 <= self.max_score <= 100:
            raise ValueError("max_score must be between 0 and 100")


@dataclass(frozen=True, slots=True)
class GateConfig:
    """CI gate. Fails when the score exceeds ``max_score`` or any finding is at least
    ``fail_on_severity``. ``None`` disables that criterion."""

    max_score: int | None = None
    fail_on_severity: Severity | None = None

    def __post_init__(self) -> None:
        if self.max_score is not None and not 0 <= self.max_score <= 100:
            raise ValueError("gate max_score must be between 0 and 100")


@dataclass(frozen=True, slots=True)
class ScoringConfig:
    """Validated scoring configuration (loaded from rules/scoring.yaml by an adapter)."""

    weights: dict[Severity, float]
    k: float
    grade_bands: tuple[GradeBand, ...]
    gate: GateConfig = field(default_factory=GateConfig)
    version: str = "1.0.0"

    def __post_init__(self) -> None:
        missing = [s.name for s in Severity if s not in self.weights]
        if missing:
            raise ValueError(f"weights missing for severities: {', '.join(missing)}")
        for severity, weight in self.weights.items():
            if not math.isfinite(weight) or weight < 0:
                raise ValueError(f"weight for {severity.name} must be a non-negative number")
        if not math.isfinite(self.k) or self.k <= 0:
            raise ValueError("K must be a positive number")
        grades = [b.grade for b in self.grade_bands]
        if not grades or grades != list(GRADES[: len(grades)]) or grades[0] != "A":
            raise ValueError(f"grade bands must be in order starting at A, e.g. {GRADES}")
        limits = [b.max_score for b in self.grade_bands]
        if any(b <= a for a, b in zip(limits, limits[1:], strict=False)):
            raise ValueError("grade band max_score values must strictly increase")
        if limits[-1] != 100:
            raise ValueError("the last grade band must end at 100")

    def weight(self, severity: Severity) -> float:
        return self.weights[severity]

    def grade_for(self, score: int) -> str:
        for band in self.grade_bands:
            if score <= band.max_score:
                return band.grade
        return self.grade_bands[-1].grade


@dataclass(frozen=True, slots=True)
class SeverityBreakdown:
    severity: Severity
    count: int
    weight: float
    weighted: float


@dataclass(frozen=True, slots=True)
class FileBreakdown:
    source_file: str
    count: int
    weighted: float


@dataclass(frozen=True, slots=True)
class RuleBreakdown:
    rule_id: str
    severity: Severity
    weight: float
    count: int
    weighted: float


@dataclass(frozen=True, slots=True)
class GateResult:
    passed: bool
    reasons: tuple[str, ...] = ()
    max_score: int | None = None
    fail_on_severity: Severity | None = None


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Score (0 = no weighted findings, 100 = saturated) with its full breakdown.

    Breakdowns attribute the *weighted sum* (linear) to severities, files and rules; the
    score itself is a saturating function of that sum, so per-item score points are not
    additive and are intentionally not reported.
    """

    score: int
    grade: str
    weighted_total: float
    gate: GateResult
    by_severity: tuple[SeverityBreakdown, ...] = ()
    by_file: tuple[FileBreakdown, ...] = ()
    by_rule: tuple[RuleBreakdown, ...] = ()
    k: float = 0.0
    method: str = METHOD

    def __post_init__(self) -> None:
        if isinstance(self.score, bool) or not isinstance(self.score, int):
            raise TypeError("score must be an int")
        if not 0 <= self.score <= 100:
            raise ValueError("score must be between 0 and 100")
        if self.grade not in GRADES:
            raise ValueError(f"grade must be one of {GRADES}")
        if self.weighted_total < 0:
            raise ValueError("weighted_total must be non-negative")

    @property
    def severity_counts(self) -> dict[Severity, int]:
        return {b.severity: b.count for b in self.by_severity}

    @property
    def finding_count(self) -> int:
        return sum(b.count for b in self.by_severity)
