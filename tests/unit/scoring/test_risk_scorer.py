"""Risk scorer: formula, grades, gate, breakdowns, bounds, determinism and calibration."""

from __future__ import annotations

import itertools
import math
import random
from datetime import UTC, datetime
from pathlib import Path

import pytest

from auditor.adapters.scoring import WeightedSeverityScorer
from auditor.bootstrap.container import (
    build_parser_registry,
    build_policy_engine,
    build_risk_scorer,
    load_policy,
    load_scoring,
)
from auditor.domain.finding import SCAN_SCOPE, Finding
from auditor.domain.policy import CheckSpec, Rule
from auditor.domain.resource import Resource
from auditor.domain.risk import GateConfig, ScoringConfig, bounded_score
from auditor.domain.value_objects import CloudProvider, IaCFormat, Severity

ROOT = Path(__file__).resolve().parents[3]
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
CONFIG = load_scoring()
C, H, M, L, INF = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
_counter = itertools.count()


def finding(severity: Severity, rule: str = "AWS-T-001", file: str = "main.tf") -> Finding:
    n = next(_counter)
    resource = Resource.create(
        provider=CloudProvider.AWS,
        resource_type="aws_s3_bucket",
        name=f"r{n}",
        attributes={},
        source_file=file,
        source_format=IaCFormat.TERRAFORM,
        native_type="aws_s3_bucket",
        source_line=1,
    )
    rule_obj = Rule(
        rule_id=rule,
        title="t",
        enabled=True,
        severity=severity,
        provider="aws",
        resource_type="aws_s3_bucket",
        check=CheckSpec("s3_versioning"),
        rationale="r",
        remediation="m",
        version="1.0.0",
    )
    return Finding.from_rule(
        scan_id="scan_t", rule=rule_obj, resource=resource, message="m", detected_at=NOW
    )


def expected(weighted: float, k: float = CONFIG.k) -> int:
    return math.floor(100 * (1 - math.exp(-weighted / k)) + 0.5)


@pytest.fixture(scope="module")
def scorer() -> WeightedSeverityScorer:
    return build_risk_scorer()


# --- configuration ---------------------------------------------------------------------


def test_configured_weights_match_the_specification():
    assert {s.name: w for s, w in CONFIG.weights.items()} == {
        "CRITICAL": 10,
        "HIGH": 7,
        "MEDIUM": 4,
        "LOW": 1,
        "INFO": 0,
    }
    assert CONFIG.k == 40
    assert [b.grade for b in CONFIG.grade_bands] == ["A", "B", "C", "D", "F"]


# --- zero findings ------------------------------------------------------------------------


def test_zero_findings_is_score_zero_grade_a_and_passes(scorer):
    a = scorer.assess([])
    assert (a.score, a.grade, a.weighted_total, a.gate.passed) == (0, "A", 0.0, True)
    assert a.by_file == () and a.by_rule == () and a.finding_count == 0
    assert all(b.count == 0 for b in a.by_severity)


def test_info_only_findings_score_zero(scorer):
    a = scorer.assess([finding(INF) for _ in range(50)])
    assert (a.score, a.grade, a.gate.passed) == (0, "A", True)


# --- each severity ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "score", "grade", "gate"),
    [
        (C, 22, "B", False),  # fails: CRITICAL is a blocking severity
        (H, 16, "B", True),
        (M, 10, "A", True),
        (L, 2, "A", True),
        (INF, 0, "A", True),
    ],
)
def test_single_finding_of_each_severity(scorer, severity, score, grade, gate):
    a = scorer.assess([finding(severity)])
    assert a.weighted_total == CONFIG.weight(severity)
    assert a.score == score == expected(CONFIG.weight(severity))
    assert a.grade == grade and a.gate.passed is gate


# --- mixed findings and breakdowns --------------------------------------------------------


def test_mixed_findings_and_breakdowns(scorer):
    fs = [
        finding(C, "AWS-A-001", "a.tf"),
        finding(H, "AWS-B-001", "a.tf"),
        finding(H, "AWS-B-001", "b.yaml"),
        finding(M, "AWS-C-001", "b.yaml"),
        finding(L, "AWS-D-001", "c.tf"),
    ]
    a = scorer.assess(fs)
    assert a.weighted_total == 10 + 7 + 7 + 4 + 1 == 29
    assert a.score == expected(29) == 52 and a.grade == "D"
    assert a.severity_counts == {C: 1, H: 2, M: 1, L: 1, INF: 0}
    assert [(b.source_file, b.count, b.weighted) for b in a.by_file] == [
        ("a.tf", 2, 17),
        ("b.yaml", 2, 11),
        ("c.tf", 1, 1),
    ]
    assert [(r.rule_id, r.count, r.weighted) for r in a.by_rule] == [
        ("AWS-B-001", 2, 14),
        ("AWS-A-001", 1, 10),
        ("AWS-C-001", 1, 4),
        ("AWS-D-001", 1, 1),
    ]
    assert sum(b.weighted for b in a.by_severity) == a.weighted_total
    assert sum(b.weighted for b in a.by_file) == a.weighted_total
    assert sum(r.weighted for r in a.by_rule) == a.weighted_total
    assert not a.gate.passed and len(a.gate.reasons) == 2


def test_scan_scoped_findings_are_grouped_under_the_scan_scope(scorer):
    rule = Rule(
        rule_id="AWS-CT-001",
        title="t",
        enabled=True,
        severity=H,
        provider="aws",
        resource_type="aws_cloudtrail",
        check=CheckSpec("cloudtrail_enabled"),
        rationale="r",
        remediation="m",
        version="1.0.0",
    )
    f = Finding.from_rule(scan_id="s", rule=rule, resource=None, message="m", detected_at=NOW)
    assert scorer.assess([f]).by_file[0].source_file == SCAN_SCOPE


# --- monotonicity, bounds, determinism ----------------------------------------------------


def test_adding_any_finding_never_lowers_the_score(scorer):
    rng = random.Random(1234)
    findings: list[Finding] = []
    previous = 0
    for _ in range(200):
        findings.append(finding(rng.choice(list(Severity))))
        score = scorer.assess(findings).score
        assert score >= previous
        previous = score


def test_higher_severity_never_scores_lower(scorer):
    order = [INF, L, M, H, C]
    scores = [scorer.assess([finding(s)]).score for s in order]
    assert scores == sorted(scores)


def test_score_is_capped_at_100(scorer):
    a = scorer.assess([finding(C) for _ in range(2000)])
    assert a.score == 100 and a.grade == "F"
    assert bounded_score(1e12, 40) == 100 and bounded_score(0, 40) == 0


@pytest.mark.parametrize("weighted", [0, 0.5, 1, 4, 7, 10, 29, 40, 81, 162, 400, 1e6])
def test_bounded_score_matches_the_documented_formula(weighted):
    assert 0 <= bounded_score(weighted, 40) == expected(weighted) <= 100


def test_bounded_score_rejects_invalid_input():
    for args in [(-1, 40), (1, 0), (1, -5), (float("nan"), 40), (1, float("inf"))]:
        with pytest.raises(ValueError):
            bounded_score(*args)


def test_assessment_is_deterministic_and_order_independent(scorer):
    fs = [finding(s, f"AWS-R-{i % 3}", f"f{i % 4}.tf") for i, s in enumerate([C, H, M, L, INF] * 6)]
    first = scorer.assess(fs)
    shuffled = list(fs)
    random.Random(7).shuffle(shuffled)
    assert scorer.assess(shuffled) == first == scorer.assess(list(reversed(fs)))


# --- grade boundaries ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "grade"),
    [
        (0, "A"),
        (10, "A"),
        (11, "B"),
        (30, "B"),
        (31, "C"),
        (50, "C"),
        (51, "D"),
        (70, "D"),
        (71, "F"),
        (100, "F"),
    ],
)
def test_grade_boundaries(score, grade):
    assert CONFIG.grade_for(score) == grade


def test_grade_boundaries_through_the_formula():
    """Smallest weighted sums that cross each band edge, with K=40."""

    def first_weight_with_score_above(limit):
        w = 0.0
        while expected(w) <= limit:
            w += 0.01
        return w

    for limit, below, above in [(10, "A", "B"), (30, "B", "C"), (50, "C", "D"), (70, "D", "F")]:
        w = first_weight_with_score_above(limit)
        assert CONFIG.grade_for(bounded_score(w - 0.01, 40)) == below
        assert CONFIG.grade_for(bounded_score(w, 40)) == above


# --- gate ---------------------------------------------------------------------------------


def make_config(**gate) -> ScoringConfig:
    return ScoringConfig(
        weights=dict(CONFIG.weights),
        k=CONFIG.k,
        grade_bands=CONFIG.grade_bands,
        gate=GateConfig(**gate),
    )


def test_gate_threshold_is_exclusive():
    scorer = WeightedSeverityScorer(make_config(max_score=16))
    assert scorer.assess([finding(H)]).gate.passed  # 16 is not above 16
    assert not scorer.assess([finding(H), finding(L)]).gate.passed


def test_gate_severity_criterion():
    scorer = WeightedSeverityScorer(make_config(fail_on_severity=H))
    assert not scorer.assess([finding(H)]).gate.passed
    assert scorer.assess([finding(M)] * 1).gate.passed


def test_gate_can_be_disabled():
    scorer = WeightedSeverityScorer(make_config())
    assert scorer.assess([finding(C) for _ in range(100)]).gate.passed


# --- calibration against the shipped fixtures ---------------------------------------------


@pytest.mark.parametrize(
    ("path", "weighted", "score", "grade", "passed"),
    [
        ("samples/terraform/secure.tf", 0, 0, "A", True),
        ("samples/cloudformation/secure.yaml", 0, 0, "A", True),
        ("tests/fixtures/secure_template.json", 15, 31, "C", True),
        ("samples/terraform/insecure.tf", 81, 87, "F", False),
        ("samples/cloudformation/insecure.yaml", 81, 87, "F", False),
    ],
)
def test_calibration_on_supplied_fixtures(scorer, path, weighted, score, grade, passed):
    result = build_policy_engine().evaluate(
        load_policy(), build_parser_registry().parse(ROOT / path), scan_id="scan_cal"
    )
    a = scorer.assess(result.findings)
    assert (a.weighted_total, a.score, a.grade, a.gate.passed) == (weighted, score, grade, passed)
