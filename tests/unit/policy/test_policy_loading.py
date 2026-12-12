"""Policy-as-code loading: baseline validity and malformed policy handling."""

from __future__ import annotations

import pytest

from auditor.adapters.policy.yaml_policy_repository import YamlPolicyRepository, parse_policy
from auditor.domain.errors import PolicyValidationError
from auditor.domain.value_objects import Severity

REQUIRED_CHECKS = {
    "s3_public_access",
    "s3_encryption",
    "s3_versioning",
    "sg_public_ingress",
    "rds_public_access",
    "rds_storage_encryption",
    "ebs_encryption",
    "iam_wildcard_action_resource",
    "cloudtrail_enabled",
    "hardcoded_secrets",
}

RULE = """
  - id: TEST-RULE-001
    title: Test rule
    enabled: true
    severity: HIGH
    provider: aws
    resource_type: aws_s3_bucket
    check: {name: s3_versioning, parameters: {}}
    rationale: r
    remediation: m
    version: 1.0.0
"""
HEADER = "schema_version: 1\nname: test\nversion: 1.0.0\nrules:\n"


def test_baseline_loads_and_validates(baseline, engine):
    assert baseline.name == "iac-security-baseline" and len(baseline.digest) == 64
    assert engine.validate(baseline) == []
    assert {r.check.name for r in baseline.rules} == REQUIRED_CHECKS
    for rule in baseline.rules:
        assert rule.enabled and rule.rationale and rule.remediation and rule.frameworks
        assert rule.fix is not None and rule.fix.guidance


def test_minimal_policy_parses():
    policy = parse_policy(HEADER + RULE)
    rule = policy.get("TEST-RULE-001")
    assert rule.severity is Severity.HIGH and rule.fix is None and rule.frameworks == ()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("rules: [unclosed", "not valid YAML"),
        ("- just\n- a list\n", "must be a mapping"),
        ("", "must be a mapping"),
        (HEADER.replace("schema_version: 1", "schema_version: 2") + RULE, "schema_version"),
        (HEADER + "rules: []\n", "rules"),
        (HEADER + RULE.replace("severity: HIGH", "severity: SEVERE"), "rule TEST-RULE-001"),
        (HEADER + RULE.replace("severity: HIGH", "severity: high"), "severity"),
        (HEADER + RULE.replace("version: 1.0.0", "version: one"), "version"),
        (HEADER + RULE.replace("provider: aws", "provider: oracle"), "provider"),
        (HEADER + RULE.replace("    rationale: r\n", ""), "rationale"),
        (HEADER + RULE.replace("enabled: true", "enabled: true\n    owner: me"), "owner"),
        (HEADER + RULE.replace("id: TEST-RULE-001", "id: lower-case"), "id"),
        (HEADER + RULE + RULE, "duplicate"),
        (
            HEADER
            + RULE.replace("check: {name: s3_versioning, parameters: {}}", "check: s3_versioning"),
            "check",
        ),
    ],
)
def test_malformed_policy_is_rejected_with_a_readable_error(text, expected):
    with pytest.raises(PolicyValidationError) as exc:
        parse_policy(text, source="bad.yaml")
    assert expected.lower() in str(exc.value).lower()


def test_unsafe_yaml_tags_are_rejected():
    text = HEADER + RULE + "extra: !!python/object/apply:os.system ['echo pwned']\n"
    with pytest.raises(PolicyValidationError):
        parse_policy(text)


def test_oversized_policy_is_rejected():
    with pytest.raises(PolicyValidationError, match="exceeds"):
        parse_policy(HEADER + RULE + "#" * 2_000_000)


def test_repository_missing_file(tmp_path):
    with pytest.raises(PolicyValidationError, match="not found"):
        YamlPolicyRepository(tmp_path / "nope.yaml").load_policy()


def test_repository_reads_file(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text(HEADER + RULE, encoding="utf-8")
    assert YamlPolicyRepository(path).load_policy().get("TEST-RULE-001") is not None
