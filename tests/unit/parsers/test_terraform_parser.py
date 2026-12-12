import pytest

from auditor.domain.errors import ParseError
from auditor.domain.services.redaction import REDACTED
from auditor.domain.value_objects import CloudProvider, IaCFormat, UnresolvedValue
from tests.unit.parsers.conftest import SAMPLES, by_name, declared_line_contains

INSECURE = SAMPLES / "terraform" / "insecure.tf"
SECURE = SAMPLES / "terraform" / "secure.tf"


def test_insecure_sample_resources(tf):
    resources = by_name(tf.parse(INSECURE, display_name="terraform/insecure.tf"))
    assert {r.resource_type for r in resources.values()} == {
        "aws_s3_bucket",
        "aws_security_group",
        "aws_rds_instance",
        "aws_ebs_volume",
        "aws_iam_policy",
        "aws_cloudtrail",
    }
    for r in resources.values():
        assert r.provider is CloudProvider.AWS
        assert r.source_format is IaCFormat.TERRAFORM
        assert r.source_file == "terraform/insecure.tf"
        assert declared_line_contains(INSECURE, r.source_line, f'"{r.native_type}" "{r.name}"')


def test_nested_blocks_are_lists_of_dicts(tf):
    sg = by_name(tf.parse(INSECURE))["insecure_sg"].attributes
    assert [i["from_port"] for i in sg["ingress"]] == [22, 3389, 0]
    assert sg["ingress"][0]["cidr_blocks"] == ["0.0.0.0/0"]
    assert sg["ingress"][1]["ipv6_cidr_blocks"] == ["::/0"]
    assert sg["egress"][0]["protocol"] == "-1"
    versioning = [r for r in tf.parse(SECURE) if r.resource_type == "aws_s3_bucket_versioning"]
    assert versioning[0].attributes["versioning_configuration"] == [{"status": "Enabled"}]


def test_deeply_nested_blocks(tf):
    resources = [
        r
        for r in tf.parse(SECURE)
        if r.resource_type == "aws_s3_bucket_server_side_encryption_configuration"
    ]
    sse = resources[0].attributes["rule"][0]["apply_server_side_encryption_by_default"][0]
    assert sse["sse_algorithm"] == "aws:kms"
    assert isinstance(sse["kms_master_key_id"], UnresolvedValue)


def test_unresolved_expressions(tf):
    resources = by_name(tf.parse(INSECURE))
    trail = resources["insecure_trail"].attributes
    assert trail["s3_bucket_name"] == UnresolvedValue(
        "aws_s3_bucket.insecure_bucket.id", "terraform"
    )
    tags = resources["insecure_bucket"].attributes["tags"]
    assert tags["Environment"] == UnresolvedValue("var.environment", "terraform")
    assert resources["insecure_bucket"].tags == {"Sample": "insecure"}  # only literal tags


def test_literals_types_and_aliases(tf):
    db = by_name(tf.parse(INSECURE))["insecure_db"]
    assert db.native_type == "aws_db_instance" and db.resource_type == "aws_rds_instance"
    assert db.attributes["publicly_accessible"] is True
    assert db.attributes["backup_retention_period"] == 0
    assert db.attributes["engine"] == "mysql"


def test_hard_coded_password_is_redacted_and_variable_kept(tf):
    insecure = by_name(tf.parse(INSECURE))["insecure_db"].attributes
    secure = by_name(tf.parse(SECURE))["secure_db"].attributes
    assert insecure["password"] == REDACTED
    assert secure["password"] == UnresolvedValue("var.db_password", "terraform")


def test_heredoc_json_policy_is_decoded(tf):
    policy = by_name(tf.parse(INSECURE))["insecure_policy"].attributes["policy"]
    assert policy["Statement"][0] == {"Effect": "Allow", "Action": "*", "Resource": "*"}


def test_interpolated_string_and_escapes(tf, tmp_path):
    f = tmp_path / "x.tf"
    f.write_text(
        'resource "aws_s3_bucket" "b" {\n  bucket = "logs-${var.env}"\n'
        '  note = "say \\"hi\\"\\n"\n  literal = "$${not_interpolated}"\n}\n',
        encoding="utf-8",
    )
    attrs = tf.parse(f)[0].attributes
    assert attrs["bucket"] == UnresolvedValue("logs-${var.env}", "terraform")
    assert attrs["note"] == 'say "hi"\n'
    assert attrs["literal"] == "${not_interpolated}"


def test_line_is_none_when_header_is_ambiguous(tf, tmp_path):
    f = tmp_path / "x.tf"
    f.write_text(
        '/*\nresource "aws_s3_bucket" "b" {\n*/\nresource "aws_s3_bucket" "b" {\n}\n',
        encoding="utf-8",
    )
    assert tf.parse(f)[0].source_line is None


def test_syntax_error_is_safe_and_actionable(tf, tmp_path):
    f = tmp_path / "broken.tf"
    f.write_text(
        'resource "aws_s3_bucket" "b" {\n  password = "TopSecretValue"\n', encoding="utf-8"
    )
    with pytest.raises(ParseError) as exc:
        tf.parse(f, display_name="broken.tf")
    err = exc.value
    assert err.file == "broken.tf" and err.hint and err.line is not None
    assert "TopSecretValue" not in str(err)


def test_supports(tf, tmp_path):
    (tmp_path / "a.tf").write_text("", encoding="utf-8")
    (tmp_path / "a.tfvars").write_text("", encoding="utf-8")
    assert tf.supports(tmp_path / "a.tf")
    assert not tf.supports(tmp_path / "a.tfvars")
    assert not tf.supports(tmp_path / "missing.tf")


def test_size_limit_and_binary(tmp_path):
    from auditor.adapters.parsers import TerraformParser

    big = tmp_path / "big.tf"
    big.write_text("#" * 2048, encoding="utf-8")
    with pytest.raises(ParseError, match="limit"):
        TerraformParser(max_bytes=1024).parse(big)
    binary = tmp_path / "bin.tf"
    binary.write_bytes(b"resource\x00\x01")
    with pytest.raises(ParseError, match="binary"):
        TerraformParser().parse(binary)
