"""Policy engine behaviour: disabled rules, unknown checks, parameters, isolation, scope."""

from __future__ import annotations

import ast
import dataclasses

import pytest

from auditor.adapters.checks import builtin_checks
from auditor.adapters.checks.base import BaseCheck
from auditor.adapters.policy.yaml_policy_repository import parse_policy
from auditor.adapters.system import FixedClock
from auditor.application.check_registry import CheckRegistry
from auditor.application.policy_engine import PolicyEngine
from auditor.domain.errors import PolicyValidationError
from auditor.domain.finding import SCAN_SCOPE
from auditor.domain.policy import CheckSpec, Policy

from .conftest import CFN_HEADER, NOW, ROOT, rule_ids

OPEN_SSH = """
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""


def with_rule(policy: Policy, rule_id: str, **changes) -> Policy:
    rules = tuple(
        dataclasses.replace(r, **changes) if r.rule_id == rule_id else r for r in policy.rules
    )
    return dataclasses.replace(policy, rules=rules)


def test_disabled_rule_is_skipped_and_reported(scan, baseline):
    assert "AWS-EC2-001" in rule_ids(scan(OPEN_SSH))
    policy = with_rule(baseline, "AWS-EC2-001", enabled=False)
    result = scan(OPEN_SSH, policy=policy)
    assert "AWS-EC2-001" not in rule_ids(result)
    assert "AWS-EC2-001" in result.rules_skipped_disabled
    assert "AWS-EC2-001" not in result.rules_evaluated


def test_unknown_check_in_enabled_rule_fails_validation(engine, baseline):
    policy = with_rule(baseline, "AWS-S3-003", check=CheckSpec("no_such_check"))
    with pytest.raises(PolicyValidationError, match="AWS-S3-003.*unknown check 'no_such_check'"):
        engine.validate(policy)
    with pytest.raises(PolicyValidationError):
        engine.evaluate(policy, [], scan_id="scan_x")


def test_unknown_check_in_disabled_rule_is_only_a_warning(scan, baseline):
    policy = with_rule(baseline, "AWS-S3-003", check=CheckSpec("no_such_check"), enabled=False)
    result = scan(OPEN_SSH, policy=policy)
    assert any("no_such_check" in w for w in result.warnings)
    assert "AWS-EC2-001" in rule_ids(result)


@pytest.mark.parametrize(
    "parameters",
    [
        {"ports": "22"},
        {"ports": [70000]},
        {"ports": [22], "colour": "red"},
        {"all_ports": "yes"},
        {},
    ],
)
def test_invalid_parameters_fail_validation(engine, baseline, parameters):
    policy = with_rule(baseline, "AWS-EC2-001", check=CheckSpec("sg_public_ingress", parameters))
    with pytest.raises(PolicyValidationError, match="AWS-EC2-001"):
        engine.validate(policy)


def test_bool_is_not_accepted_as_int(engine, baseline):
    policy = with_rule(
        baseline, "GEN-SEC-001", check=CheckSpec("hardcoded_secrets", {"min_length": True})
    )
    with pytest.raises(PolicyValidationError):
        engine.validate(policy)


def test_policy_yaml_with_unknown_check_is_caught_by_engine(engine):
    text = """schema_version: 1
name: t
version: 1.0.0
rules:
  - {id: T-X-1, title: t, enabled: true, severity: LOW, provider: aws, resource_type: "*",
     check: {name: does_not_exist}, rationale: r, remediation: m, version: 1.0.0}
"""
    with pytest.raises(PolicyValidationError, match="unknown check"):
        engine.validate(parse_policy(text))


class _Exploding(BaseCheck):
    NAME = "s3_versioning"  # replaces the real check to simulate a bug

    def check_resource(self, resource, context, params):
        raise RuntimeError("boom with secret-ish details")


def test_faulty_check_is_isolated(baseline, scan):
    checks = [c for c in builtin_checks() if c.name != "s3_versioning"] + [_Exploding()]
    engine = PolicyEngine(CheckRegistry(checks), FixedClock(NOW))
    from auditor.bootstrap.container import build_parser_registry

    path = ROOT / "samples" / "terraform" / "insecure.tf"
    result = engine.evaluate(baseline, build_parser_registry().parse(path), scan_id="scan_x")
    assert any("AWS-S3-003" in e and "RuntimeError" in e for e in result.errors)
    assert all("boom" not in e for e in result.errors)  # exception text is not echoed
    assert "AWS-S3-001" in rule_ids(result)  # other rules still ran


def test_registry_rejects_duplicates_and_non_checks():
    registry = CheckRegistry(builtin_checks())
    with pytest.raises(ValueError):
        registry.register(builtin_checks()[0])
    with pytest.raises(TypeError):
        registry.register(object())  # type: ignore[arg-type]
    assert "sg_public_ingress" in registry and len(registry) == 10


def test_unresolvable_values_become_unknowns_not_findings(scan):
    text = """
variable "public" {}
resource "aws_db_instance" "db" {
  engine              = "postgres"
  publicly_accessible = var.public
  storage_encrypted   = true
}
resource "aws_iam_policy" "p" {
  policy = jsonencode({ Statement = [] })
}
"""
    result = scan(text)
    assert not {"AWS-RDS-001", "AWS-IAM-001"} & rule_ids(result)
    assert {u.rule_id for u in result.unknowns} >= {"AWS-RDS-001", "AWS-IAM-001"}


def test_cloudtrail_absence_is_a_scan_scoped_finding(scan):
    result = scan('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n')
    trail = [f for f in result.findings if f.rule_id == "AWS-CT-001"]
    assert len(trail) == 1 and trail[0].is_scan_scoped and trail[0].source_file == SCAN_SCOPE


def test_cloudtrail_absence_not_reported_without_aws_resources(scan):
    result = scan('variable "x" {}\n')
    assert result.findings == ()


def test_findings_are_sorted_by_severity_and_one_per_rule_and_resource(scan):
    result = scan(
        OPEN_SSH.replace(
            'cidr_blocks = ["0.0.0.0/0"]',
            'cidr_blocks = ["0.0.0.0/0"]\n    ipv6_cidr_blocks = ["::/0"]',
        )
    )
    ssh = [f for f in result.findings if f.rule_id == "AWS-EC2-001"]
    assert len(ssh) == 1
    ranks = [f.severity.rank for f in result.findings]
    assert ranks == sorted(ranks, reverse=True)


def test_finding_ids_are_deterministic(scan):
    first = [f.finding_id for f in scan(OPEN_SSH).findings]
    assert first == [f.finding_id for f in scan(OPEN_SSH).findings]


def test_cloudformation_resources_use_the_same_rules(scan):
    text = (
        CFN_HEADER
        + """  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: x
      SecurityGroupIngress:
        - {IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/0}
"""
    )
    assert "AWS-EC2-001" in rule_ids(scan(text, ".yaml"))


def test_engine_has_no_provider_specific_branching():
    """The core engine must stay provider-agnostic: no provider or resource names in it."""
    source = (ROOT / "auditor" / "application" / "policy_engine.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    literals = {
        n.value.lower()
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    }
    names = {n.id.lower() for n in ast.walk(tree) if isinstance(n, ast.Name)}
    for word in ("aws", "azure", "gcp", "s3", "rds", "iam", "cloudtrail", "security_group"):
        assert not any(word in lit for lit in literals if len(lit) < 40), word
        assert word not in names
    assert "CloudProvider" not in source
