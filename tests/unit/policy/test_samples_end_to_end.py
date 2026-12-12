"""End-to-end over the shipped samples: insecure files trip every rule, secure files none."""

from __future__ import annotations

import hashlib

import pytest

from auditor.bootstrap.container import build_parser_registry

from .conftest import SAMPLES

ALL_RULES = {
    "AWS-S3-001",
    "AWS-S3-002",
    "AWS-S3-003",
    "AWS-EC2-001",
    "AWS-EC2-002",
    "AWS-EC2-003",
    "AWS-RDS-001",
    "AWS-RDS-002",
    "AWS-EBS-001",
    "AWS-IAM-001",
    "AWS-CT-001",
    "GEN-SEC-001",
}


def evaluate(engine, baseline, path):
    result = engine.evaluate(baseline, build_parser_registry().parse(path), scan_id="scan_e2e")
    assert not result.errors
    return result


@pytest.mark.parametrize("name", ["terraform/insecure.tf", "cloudformation/insecure.yaml"])
def test_insecure_samples_trip_every_rule(engine, baseline, name):
    result = evaluate(engine, baseline, SAMPLES / name)
    assert {f.rule_id for f in result.findings} == ALL_RULES
    assert len(result.findings) == len(ALL_RULES)
    assert all(f.source_line for f in result.findings)


@pytest.mark.parametrize("name", ["terraform/secure.tf", "cloudformation/secure.yaml"])
def test_secure_samples_are_clean(engine, baseline, name):
    result = evaluate(engine, baseline, SAMPLES / name)
    assert result.findings == () and result.unknowns == ()


def test_evaluation_never_modifies_iac_files(engine, baseline):
    files = sorted(p for p in SAMPLES.rglob("*") if p.is_file())
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    for path in files:
        if build_parser_registry().parser_for(path):
            evaluate(engine, baseline, path)
    assert before == {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def test_cloudformation_json_samples_match_the_yaml_samples():
    """The JSON samples are the YAML samples in JSON form: same rules fire, same counts."""
    from pathlib import Path

    from auditor.bootstrap.container import build_parser_registry, build_policy_engine, load_policy

    root = Path(__file__).resolve().parents[3] / "samples"
    registry, engine, policy = build_parser_registry(), build_policy_engine(), load_policy()

    def rules(path: Path) -> list[str]:
        result = engine.evaluate(policy, registry.parse(path), scan_id="scan_json")
        return sorted(f.rule_id for f in result.findings)

    insecure_json = rules(root / "cloudformation-json" / "insecure.json")
    assert insecure_json == rules(root / "cloudformation" / "insecure.yaml")
    assert len(set(insecure_json)) == 12
    assert rules(root / "cloudformation-json" / "secure.json") == []
