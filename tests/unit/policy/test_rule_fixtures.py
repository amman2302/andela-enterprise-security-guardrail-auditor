"""Every baseline rule has violating and compliant fixtures, in Terraform and CloudFormation."""

from __future__ import annotations

import pytest

from auditor.bootstrap.container import build_parser_registry, load_policy

from .conftest import RULE_FIXTURES

POLICY = load_policy()
RULE_IDS = [r.rule_id for r in POLICY.rules]
CASES = [
    (rule_id, kind, ext)
    for rule_id in RULE_IDS
    for kind in ("violating", "compliant")
    for ext in ("tf", "yaml")
]


def test_every_rule_has_a_fixture_directory():
    assert sorted(p.name for p in RULE_FIXTURES.iterdir() if p.is_dir()) == sorted(RULE_IDS)


@pytest.mark.parametrize(
    ("rule_id", "kind", "ext"), CASES, ids=[f"{r}-{k}-{e}" for r, k, e in CASES]
)
def test_fixture(engine, baseline, rule_id, kind, ext):
    path = RULE_FIXTURES / rule_id / f"{kind}.{ext}"
    assert path.is_file(), f"missing fixture {path.relative_to(RULE_FIXTURES)}"
    resources = build_parser_registry().parse(path, display_name=path.name)
    result = engine.evaluate(baseline, resources, scan_id="scan_fx")
    hits = [f for f in result.findings if f.rule_id == rule_id]
    assert not result.errors
    if kind == "violating":
        assert len(hits) == 1, f"{rule_id} should fire once on {path.name}"
        finding = hits[0]
        rule = baseline.get(rule_id)
        assert finding.severity is rule.severity
        assert finding.rationale == rule.rationale and finding.remediation == rule.remediation
        assert finding.frameworks == rule.frameworks and finding.rule_version == rule.version
        assert finding.source_file == path.name and finding.source_line is not None
    else:
        assert hits == [], f"{rule_id} false positive on {path.name}: {hits[0].message}"
        assert not [u for u in result.unknowns if u.rule_id == rule_id]
