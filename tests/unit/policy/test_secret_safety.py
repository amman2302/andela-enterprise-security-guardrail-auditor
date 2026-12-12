"""Detected secret values must never appear in findings, evidence, unknowns or errors."""

from __future__ import annotations

from dataclasses import asdict

import pytest

from auditor.domain.services.redaction import REDACTED

from .conftest import CFN_HEADER

FAKE_PASSWORD = "Fixture-Pa55word-Value"
FAKE_ACCESS_KEY = "AKIA" + "Q" * 16  # built at runtime: never a real key
FAKE_PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE KEY-----\\nMIIEfixture\\n-----END RSA KEY-----"
FAKE_GITHUB = "ghp_" + "a1" * 18


def everything_as_text(result) -> str:
    parts = [repr(result)]
    parts += [repr(asdict(f)) for f in result.findings]
    return "\n".join(parts)


@pytest.mark.parametrize(
    ("value", "detector"),
    [
        (FAKE_PASSWORD, "sensitive_key"),
        (FAKE_ACCESS_KEY, "aws_access_key_id"),
        (FAKE_PRIVATE_KEY, "private_key"),
        (FAKE_GITHUB, "github_token"),
    ],
)
def test_secret_value_never_leaves_the_parser(scan, value, detector):
    text = f'resource "aws_lambda_function" "f" {{\n  api_key = "{value}"\n}}\n'
    result = scan(text)
    [finding] = [f for f in result.findings if f.rule_id == "GEN-SEC-001"]
    assert detector in str(finding.evidence["detectors"])
    assert finding.evidence["attribute_paths"] == "api_key"
    dump = everything_as_text(result)
    for fragment in (value, value[:12], value[-8:]):
        assert fragment not in dump
    assert REDACTED not in dump  # evidence carries metadata, not even the placeholder


def test_high_confidence_pattern_under_innocent_key(scan):
    text = (
        CFN_HEADER
        + f"""  Fn:
    Type: AWS::Lambda::Function
    Properties:
      Environment:
        Variables:
          NOTE: {FAKE_ACCESS_KEY}
"""
    )
    result = scan(text, ".yaml")
    [finding] = [f for f in result.findings if f.rule_id == "GEN-SEC-001"]
    assert finding.evidence["confidence"] == "high"
    assert FAKE_ACCESS_KEY not in everything_as_text(result)


def test_medium_confidence_can_be_disabled(scan, baseline):
    import dataclasses

    from auditor.domain.policy import CheckSpec

    rules = tuple(
        dataclasses.replace(
            r, check=CheckSpec("hardcoded_secrets", {"include_medium_confidence": False})
        )
        if r.rule_id == "GEN-SEC-001"
        else r
        for r in baseline.rules
    )
    policy = dataclasses.replace(baseline, rules=rules)
    text = f'resource "aws_db_instance" "db" {{\n  password = "{FAKE_PASSWORD}"\n}}\n'
    assert not [f for f in scan(text, policy=policy).findings if f.rule_id == "GEN-SEC-001"]


def test_resource_attributes_hold_only_the_redaction_marker(tmp_path):
    from auditor.bootstrap.container import build_parser_registry

    path = tmp_path / "main.tf"
    path.write_text(
        f'resource "aws_db_instance" "db" {{\n  password = "{FAKE_PASSWORD}"\n}}\n',
        encoding="utf-8",
    )
    [resource] = build_parser_registry().parse(path)
    assert resource.attributes["password"] == REDACTED
    assert FAKE_PASSWORD not in repr(resource)
    [hit] = resource.secret_hits
    assert (hit.path, hit.value_length, hit.placeholder) == ("password", len(FAKE_PASSWORD), False)
