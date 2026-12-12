"""Validation of rules/scoring.yaml and the domain ScoringConfig."""

from __future__ import annotations

import pytest

from auditor.adapters.scoring import load_scoring_config, parse_scoring_config
from auditor.domain.errors import PolicyValidationError
from auditor.domain.risk import GradeBand, ScoringConfig
from auditor.domain.value_objects import Severity

VALID = """schema_version: 1
version: 1.0.0
weights: {CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 1, INFO: 0}
k: 40
grades:
  - {grade: A, max_score: 10}
  - {grade: B, max_score: 30}
  - {grade: C, max_score: 50}
  - {grade: D, max_score: 70}
  - {grade: F, max_score: 100}
gate: {max_score: 50, fail_on_severity: CRITICAL}
"""


def test_valid_config_parses():
    cfg = parse_scoring_config(VALID)
    assert cfg.k == 40 and cfg.weight(Severity.HIGH) == 7
    assert cfg.gate.max_score == 50 and cfg.gate.fail_on_severity is Severity.CRITICAL


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ("k: 40", "k: 0", "k"),
        ("k: 40", "k: -1", "k"),
        ("HIGH: 7", "HIGH: -7", "HIGH"),
        ("LOW: 1, INFO: 0", "LOW: 1", "INFO"),
        ("INFO: 0", "INFO: 0, URGENT: 3", "URGENT"),
        ("{grade: B, max_score: 30}", "{grade: B, max_score: 5}", "increase"),
        ("{grade: F, max_score: 100}", "{grade: F, max_score: 99}", "100"),
        ("{grade: B, max_score: 30}", "{grade: E, max_score: 30}", "grade"),
        ("  - {grade: A, max_score: 10}\n", "", "starting at A"),
        ("max_score: 50,", "max_score: 150,", "max_score"),
        ("fail_on_severity: CRITICAL", "fail_on_severity: severe", "fail_on_severity"),
        ("schema_version: 1", "schema_version: 2", "schema_version"),
        ("version: 1.0.0", "version: latest", "version"),
        ("k: 40", "k: 40\nextra: true", "extra"),
    ],
)
def test_invalid_config_is_rejected(old, new, expected):
    assert old in VALID
    with pytest.raises(PolicyValidationError) as exc:
        parse_scoring_config(VALID.replace(old, new, 1), "s.yaml")
    assert expected.lower() in str(exc.value).lower()


@pytest.mark.parametrize("text", ["k: [", "- a\n- b\n", ""])
def test_malformed_yaml(text):
    with pytest.raises(PolicyValidationError):
        parse_scoring_config(text)


def test_gate_criteria_can_be_null():
    cfg = parse_scoring_config(
        VALID.replace(
            "gate: {max_score: 50, fail_on_severity: CRITICAL}",
            "gate: {max_score: null, fail_on_severity: null}",
        )
    )
    assert cfg.gate.max_score is None and cfg.gate.fail_on_severity is None


def test_missing_file(tmp_path):
    with pytest.raises(PolicyValidationError, match="not found"):
        load_scoring_config(tmp_path / "nope.yaml")


def test_domain_config_requires_every_severity():
    with pytest.raises(ValueError, match="INFO"):
        ScoringConfig(
            weights={s: 1.0 for s in Severity if s is not Severity.INFO},
            k=40,
            grade_bands=(GradeBand("A", 100),),
        )


def test_shipped_config_loads(tmp_path):
    from auditor.bootstrap.container import DEFAULT_SCORING_PATH

    assert load_scoring_config(DEFAULT_SCORING_PATH).version == "1.0.0"
