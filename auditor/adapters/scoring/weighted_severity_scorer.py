"""Default transparent scorer implementing ``RiskScorer`` (ADR-0007).

``weighted_sum`` is the sum of the configured severity weight of every finding; the score is
``round_half_up(100 * (1 - exp(-weighted_sum / K)))``. Output is deterministic: findings are
aggregated in sorted order with ``math.fsum`` and every breakdown is sorted.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Sequence

from auditor.domain.finding import Finding
from auditor.domain.resource import Resource
from auditor.domain.risk import (
    FileBreakdown,
    GateResult,
    RiskAssessment,
    RuleBreakdown,
    ScoringConfig,
    SeverityBreakdown,
    bounded_score,
)
from auditor.domain.value_objects import Severity


class WeightedSeverityScorer:
    """``RiskScorer`` adapter driven by a ``ScoringConfig``."""

    def __init__(self, config: ScoringConfig) -> None:
        self._config = config

    @property
    def config(self) -> ScoringConfig:
        return self._config

    def assess(
        self, findings: Sequence[Finding], resources: Sequence[Resource] = ()
    ) -> RiskAssessment:
        cfg = self._config
        ordered = sorted(findings, key=lambda f: (f.rule_id, f.source_file, f.finding_id))
        weighted_total = math.fsum(cfg.weight(f.severity) for f in ordered)
        score = bounded_score(weighted_total, cfg.k)
        return RiskAssessment(
            score=score,
            grade=cfg.grade_for(score),
            weighted_total=weighted_total,
            gate=self._gate(score, ordered),
            by_severity=self._by_severity(ordered),
            by_file=self._by_file(ordered),
            by_rule=self._by_rule(ordered),
            k=cfg.k,
        )

    def _gate(self, score: int, findings: Sequence[Finding]) -> GateResult:
        gate = self._config.gate
        reasons: list[str] = []
        if gate.max_score is not None and score > gate.max_score:
            reasons.append(f"risk score {score} exceeds the gate threshold {gate.max_score}")
        if gate.fail_on_severity is not None:
            blocking = sum(1 for f in findings if f.severity.at_least(gate.fail_on_severity))
            if blocking:
                reasons.append(
                    f"{blocking} finding(s) at or above {gate.fail_on_severity.name} severity"
                )
        return GateResult(
            passed=not reasons,
            reasons=tuple(reasons),
            max_score=gate.max_score,
            fail_on_severity=gate.fail_on_severity,
        )

    def _by_severity(self, findings: Sequence[Finding]) -> tuple[SeverityBreakdown, ...]:
        counts = {s: 0 for s in Severity}
        for f in findings:
            counts[f.severity] += 1
        return tuple(
            SeverityBreakdown(
                s, counts[s], self._config.weight(s), counts[s] * self._config.weight(s)
            )
            for s in sorted(Severity, key=lambda s: -s.rank)
        )

    def _by_file(self, findings: Sequence[Finding]) -> tuple[FileBreakdown, ...]:
        grouped: dict[str, list[float]] = defaultdict(list)
        for f in findings:
            grouped[f.source_file].append(self._config.weight(f.severity))
        rows = [FileBreakdown(name, len(w), math.fsum(w)) for name, w in grouped.items()]
        return tuple(sorted(rows, key=lambda r: (-r.weighted, -r.count, r.source_file)))

    def _by_rule(self, findings: Sequence[Finding]) -> tuple[RuleBreakdown, ...]:
        grouped: dict[str, list[Finding]] = defaultdict(list)
        for f in findings:
            grouped[f.rule_id].append(f)
        rows = []
        for rule_id, items in grouped.items():
            severity = max((f.severity for f in items), key=lambda s: s.rank)
            weights = [self._config.weight(f.severity) for f in items]
            rows.append(
                RuleBreakdown(
                    rule_id, severity, self._config.weight(severity), len(items), math.fsum(weights)
                )
            )
        return tuple(sorted(rows, key=lambda r: (-r.weighted, -r.count, r.rule_id)))
