from datetime import UTC, datetime

import pytest

from auditor.domain.finding import SCAN_SCOPE, Finding, stable_finding_id
from auditor.domain.policy import CheckSpec, FixGuidance, FrameworkMapping, Policy, Rule
from auditor.domain.resource import Resource, stable_resource_id
from auditor.domain.resource_types import (
    SUPPORTED_RESOURCE_TYPES,
    is_supported,
    normalize_resource_type,
    provider_for,
)
from auditor.domain.risk import GateResult, RiskAssessment
from auditor.domain.scan import Scan
from auditor.domain.services.redaction import REDACTED, redact
from auditor.domain.value_objects import (
    CloudProvider,
    IaCFormat,
    ScanStatus,
    Severity,
    UnresolvedValue,
)

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
TF = IaCFormat.TERRAFORM


def make_rule(rule_id="AWS-S3-001", severity=Severity.HIGH, **overrides):
    values = dict(
        rule_id=rule_id,
        title="t",
        enabled=True,
        severity=severity,
        provider="aws",
        resource_type="aws_s3_bucket",
        check=CheckSpec("s3_versioning"),
        rationale="why",
        remediation="r",
        version="1.0.0",
    )
    values.update(overrides)
    return Rule(**values)


def make_finding(scan_id="scan_1", rule=None, resource=None, **kw):
    return Finding.from_rule(
        scan_id=scan_id,
        rule=rule or make_rule(),
        resource=resource if resource is not None else make_resource(),
        message="m",
        detected_at=NOW,
        **kw,
    )


def make_resource(**overrides):
    values = dict(
        provider=CloudProvider.AWS,
        resource_type="aws_s3_bucket",
        name="logs",
        attributes={"bucket": "x"},
        source_file="main.tf",
        source_format=TF,
        native_type="aws_s3_bucket",
        source_line=3,
    )
    values.update(overrides)
    return Resource.create(**values)


class TestResource:
    def test_stable_id_is_deterministic_and_content_addressed(self):
        a, b = make_resource(), make_resource(attributes={"bucket": "other"})
        assert (
            a.resource_id
            == b.resource_id
            == stable_resource_id(TF, "main.tf", "aws_s3_bucket", "logs")
        )
        assert a.resource_id.startswith("res_")
        assert make_resource(name="other").resource_id != a.resource_id
        assert make_resource(source_file="other.tf").resource_id != a.resource_id

    def test_address(self):
        assert make_resource().address == "aws_s3_bucket.logs"

    def test_source_line_may_be_unknown(self):
        assert make_resource(source_line=None).source_line is None

    @pytest.mark.parametrize("line", [0, -1, True, "3"])
    def test_rejects_invalid_line(self, line):
        with pytest.raises(ValueError):
            make_resource(source_line=line)

    @pytest.mark.parametrize(
        "field,value",
        [
            ("resource_type", "AWS::S3::Bucket"),
            ("resource_type", ""),
            ("name", " "),
            ("source_file", ""),
        ],
    )
    def test_rejects_invalid_fields(self, field, value):
        with pytest.raises(ValueError):
            make_resource(**{field: value})

    def test_is_immutable(self):
        with pytest.raises(AttributeError):
            make_resource().name = "changed"  # type: ignore[misc]


class TestResourceTypes:
    @pytest.mark.parametrize(
        "native,fmt,expected",
        [
            ("aws_s3_bucket", TF, "aws_s3_bucket"),
            ("aws_db_instance", TF, "aws_rds_instance"),
            ("AWS::RDS::DBInstance", IaCFormat.CLOUDFORMATION_YAML, "aws_rds_instance"),
            ("AWS::EC2::Volume", IaCFormat.CLOUDFORMATION_JSON, "aws_ebs_volume"),
            ("AWS::IAM::ManagedPolicy", IaCFormat.CLOUDFORMATION_YAML, "aws_iam_policy"),
            ("AWS::CloudTrail::Trail", IaCFormat.CLOUDFORMATION_YAML, "aws_cloudtrail"),
            ("AWS::Lambda::Function", IaCFormat.CLOUDFORMATION_YAML, "aws_lambda_function"),
            ("Custom::DNSRecord", IaCFormat.CLOUDFORMATION_YAML, "cfn_custom_dns_record"),
        ],
    )
    def test_normalization(self, native, fmt, expected):
        assert normalize_resource_type(native, fmt) == expected

    def test_required_conventions_are_supported(self):
        for name in (
            "aws_s3_bucket",
            "aws_security_group",
            "aws_rds_instance",
            "aws_ebs_volume",
            "aws_iam_policy",
            "aws_cloudtrail",
        ):
            assert is_supported(name) and name in SUPPORTED_RESOURCE_TYPES
        assert not is_supported("aws_lambda_function")

    @pytest.mark.parametrize(
        "native,fmt,provider",
        [
            ("aws_instance", TF, CloudProvider.AWS),
            ("azurerm_storage_account", TF, CloudProvider.AZURE),
            ("google_storage_bucket", TF, CloudProvider.GCP),
            ("random_id", TF, CloudProvider.GENERIC),
            ("AWS::S3::Bucket", IaCFormat.CLOUDFORMATION_YAML, CloudProvider.AWS),
            ("Custom::Thing", IaCFormat.CLOUDFORMATION_YAML, CloudProvider.GENERIC),
        ],
    )
    def test_provider_detection(self, native, fmt, provider):
        assert provider_for(native, fmt) is provider


class TestRedaction:
    def test_redacts_secret_keys_and_values_but_keeps_references(self):
        data = {
            "password": "hunter2",
            "MasterUserPassword": "x",
            "username": "admin",
            "kms_key_id": "arn:aws:kms:...",
            "db_password": UnresolvedValue("var.p", "terraform"),
            "note": "AKIAABCDEFGHIJKLMNOP",
            "nested": [{"api_key": "k"}],
            "secret_arn": "arn:x",
        }
        out = redact(data)
        assert out["password"] == out["MasterUserPassword"] == out["note"] == REDACTED
        assert out["nested"][0]["api_key"] == REDACTED
        assert out["username"] == "admin" and out["kms_key_id"] == "arn:aws:kms:..."
        assert out["secret_arn"] == "arn:x"
        assert isinstance(out["db_password"], UnresolvedValue)
        assert data["password"] == "hunter2"  # input not mutated


class TestScanAndFinding:
    def test_scan_lifecycle(self):
        scan = Scan.new(scan_id="scan_1", source_name="samples", triggered_by="cli", now=NOW)
        assert scan.status is ScanStatus.PENDING
        scan.start(NOW)
        finding = make_finding()
        risk = RiskAssessment(score=40, grade="C", weighted_total=7.0, gate=GateResult(True))
        scan.complete(
            now=NOW,
            file_count=1,
            resource_count=1,
            findings=[finding],
            risk=risk,
            policy_version="v1",
        )
        assert scan.status is ScanStatus.COMPLETED and scan.findings == [finding]
        with pytest.raises(ValueError):
            scan.fail(now=NOW, reason="late")

    def test_scan_rejects_naive_timestamps_and_unknown_trigger(self):
        with pytest.raises(ValueError):
            Scan.new(scan_id="s", source_name="x", triggered_by="cli", now=datetime(2026, 1, 1))
        with pytest.raises(ValueError):
            Scan.new(scan_id="s", source_name="x", triggered_by="email", now=NOW)

    def test_scan_rejects_foreign_findings(self):
        scan = Scan.new(scan_id="scan_1", source_name="x", triggered_by="api", now=NOW)
        scan.start(NOW)
        other = make_finding(scan_id="scan_2")
        with pytest.raises(ValueError):
            scan.complete(
                now=NOW,
                file_count=1,
                resource_count=1,
                findings=[other],
                risk=RiskAssessment(0, "A", 0.0, GateResult(True)),
                policy_version="v1",
            )

    def test_finding_id_is_stable_and_inherits_resource_location(self):
        resource = make_resource()
        f = make_finding(rule=make_rule("AWS-R-1"), resource=resource)
        assert f.finding_id == stable_finding_id("scan_1", "AWS-R-1", resource.resource_id)
        assert (f.source_file, f.source_line, f.resource_type) == ("main.tf", 3, "aws_s3_bucket")

    def test_severity_ordering(self):
        assert Severity.CRITICAL.at_least(Severity.HIGH)
        assert not Severity.LOW.at_least(Severity.MEDIUM)
        assert sorted([Severity.HIGH, Severity.INFO], key=lambda s: s.rank) == [
            Severity.INFO,
            Severity.HIGH,
        ]

    def test_risk_assessment_validation(self):
        with pytest.raises(ValueError):
            RiskAssessment(score=101, grade="A", weighted_total=0, gate=GateResult(True))
        with pytest.raises(ValueError):
            RiskAssessment(score=10, grade="Z", weighted_total=0, gate=GateResult(True))


class TestPolicyModel:
    def test_rule_validation(self):
        with pytest.raises(ValueError):
            make_rule(rule_id="bad id")
        with pytest.raises(ValueError):
            make_rule(version="v1")
        with pytest.raises(ValueError):
            make_rule(provider="oracle")

    def test_applies_to_filters_on_data_only(self):
        res = make_resource()
        assert make_rule().applies_to(res)
        assert make_rule(provider="*", resource_type="*").applies_to(res)
        assert not make_rule(resource_type="aws_ebs_volume").applies_to(res)
        assert not make_rule(provider="azure").applies_to(res)

    def test_policy_rejects_duplicate_ids_and_lists_enabled(self):
        with pytest.raises(ValueError):
            Policy(name="p", version="1.0.0", rules=(make_rule(), make_rule()))
        p = Policy(
            name="p", version="1.0.0", rules=(make_rule(), make_rule("AWS-S3-002", enabled=False))
        )
        assert [r.rule_id for r in p.enabled_rules] == ["AWS-S3-001"]
        assert p.get("AWS-S3-002") is not None and p.get("NOPE-1") is None


class TestFindingModel:
    def test_carries_rule_metadata(self):
        rule = make_rule(
            frameworks=(FrameworkMapping("CIS", "2.1.1"),),
            fix=FixGuidance("do x", "snippet", "hcl"),
        )
        f = make_finding(rule=rule, evidence={"attribute": "acl"})
        assert f.rationale == "why" and f.rule_version == "1.0.0"
        assert f.frameworks == rule.frameworks and f.fix_snippet == "snippet"
        assert f.resource_address == "aws_s3_bucket.logs" and not f.is_scan_scoped

    def test_scan_scoped_finding(self):
        f = Finding.from_rule(
            scan_id="scan_1", rule=make_rule(), resource=None, message="m", detected_at=NOW
        )
        assert f.is_scan_scoped and f.resource_id is None and f.source_file == SCAN_SCOPE

    @pytest.mark.parametrize(
        "evidence",
        [
            {"BadKey": "x"},
            {"k": ["list"]},
            {"k": REDACTED},
            {f"k{i}": i for i in range(21)},
        ],
    )
    def test_evidence_must_be_safe_scalars(self, evidence):
        with pytest.raises((ValueError, TypeError)):
            make_finding(evidence=evidence)

    def test_long_evidence_strings_are_truncated(self):
        f = make_finding(evidence={"k": "x" * 1000})
        assert len(str(f.evidence["k"])) <= 300
