import pytest

from auditor.domain.errors import ParseError
from auditor.domain.services.redaction import REDACTED
from auditor.domain.value_objects import CloudProvider, IaCFormat, UnresolvedValue
from tests.unit.parsers.conftest import FIXTURES, SAMPLES, by_name, declared_line_contains

INSECURE = SAMPLES / "cloudformation" / "insecure.yaml"
SECURE = SAMPLES / "cloudformation" / "secure.yaml"
JSON_FIXTURE = FIXTURES / "secure_template.json"


def test_insecure_yaml_sample(cfn_yaml):
    resources = by_name(cfn_yaml.parse(INSECURE))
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
        assert r.source_format is IaCFormat.CLOUDFORMATION_YAML
        assert declared_line_contains(INSECURE, r.source_line, f"{r.name}:")
    assert resources["InsecureDatabase"].native_type == "AWS::RDS::DBInstance"


def test_intrinsic_tags_become_unresolved_long_form(cfn_yaml):
    resources = by_name(cfn_yaml.parse(INSECURE))
    name = resources["InsecureBucket"].attributes["BucketName"]
    assert name.origin == "Fn::Sub" and "auditor-sample-insecure-${Environment}" in name.expression
    trail = resources["InsecureTrail"].attributes["S3BucketName"]
    assert trail == UnresolvedValue('{"Ref":"InsecureBucket"}', "Ref")
    secure = by_name(cfn_yaml.parse(SECURE))
    kms = secure["SecureTrail"].attributes["KMSKeyId"]
    assert kms == UnresolvedValue('{"Fn::GetAtt":["SecureKey","Arn"]}', "Fn::GetAtt")
    join = resources["InsecureSecurityGroup"].attributes["GroupDescription"]
    assert join.origin == "Fn::Join"


def test_nested_properties_and_tags(cfn_yaml):
    resources = by_name(cfn_yaml.parse(INSECURE))
    ingress = resources["InsecureSecurityGroup"].attributes["SecurityGroupIngress"]
    assert [(i.get("FromPort"), i.get("CidrIp"), i.get("CidrIpv6")) for i in ingress] == [
        (22, "0.0.0.0/0", None),
        (3389, None, "::/0"),
        (None, "0.0.0.0/0", None),
    ]
    statement = resources["InsecurePolicy"].attributes["PolicyDocument"]["Statement"][0]
    assert statement["Action"] == "*"
    assert resources["InsecureBucket"].tags == {"Sample": "insecure"}


def test_password_redacted_and_parameter_reference_kept(cfn_yaml):
    insecure = by_name(cfn_yaml.parse(INSECURE))["InsecureDatabase"].attributes
    secure = by_name(cfn_yaml.parse(SECURE))["SecureDatabase"].attributes
    assert insecure["MasterUserPassword"] == REDACTED
    assert isinstance(secure["MasterUserPassword"], UnresolvedValue)


def test_version_date_is_not_converted(cfn_yaml, tmp_path):
    f = tmp_path / "t.yaml"
    f.write_text(
        "AWSTemplateFormatVersion: 2010-09-09\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"
        "    Properties:\n      Created: 2024-01-01\n",
        encoding="utf-8",
    )
    assert cfn_yaml.parse(f)[0].attributes["Created"] == "2024-01-01"


def test_rejects_python_object_tags(cfn_yaml, tmp_path):
    f = tmp_path / "evil.yaml"
    f.write_text(
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n"
        "    Type: !!python/object/apply:os.system ['echo pwned']\n",
        encoding="utf-8",
    )
    with pytest.raises(ParseError, match="unsafe YAML tag") as exc:
        cfn_yaml.parse(f)
    assert exc.value.line == 4


def test_rejects_unknown_custom_tags(cfn_yaml, tmp_path):
    f = tmp_path / "t.yaml"
    f.write_text(
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"
        "    Properties:\n      X: !Evil thing\n",
        encoding="utf-8",
    )
    with pytest.raises(ParseError, match="tag"):
        cfn_yaml.parse(f)


def test_rejects_alias_bombs(cfn_yaml, tmp_path):
    lines = ["AWSTemplateFormatVersion: '2010-09-09'", "a: &a [x, x]"]
    lines += [f"l{i}: &l{i} [*a, *a]" for i in range(60)]
    lines += ["Resources:", "  B:", "    Type: AWS::S3::Bucket"]
    f = tmp_path / "bomb.yaml"
    f.write_text("\n".join(lines), encoding="utf-8")
    with pytest.raises(ParseError, match="aliases"):
        cfn_yaml.parse(f)


def test_syntax_error_has_line_and_no_content(cfn_yaml, tmp_path):
    f = tmp_path / "bad.yaml"
    f.write_text(
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"
        "   Properties: SecretValue123: [\n",
        encoding="utf-8",
    )
    with pytest.raises(ParseError) as exc:
        cfn_yaml.parse(f, display_name="bad.yaml")
    assert exc.value.line is not None and "SecretValue123" not in str(exc.value)


@pytest.mark.parametrize(
    "body,match",
    [
        ("AWSTemplateFormatVersion: '2010-09-09'\nDescription: none\n", "Resources"),
        (
            "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Properties: {}\n",
            "no 'Type'",
        ),
        (
            "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"
            "    Properties: [1]\n",
            "Properties",
        ),
    ],
)
def test_structure_errors(cfn_yaml, tmp_path, body, match):
    f = tmp_path / "s.yaml"
    f.write_text(body, encoding="utf-8")
    with pytest.raises(ParseError, match=match):
        cfn_yaml.parse(f)


def test_json_parser(cfn_json):
    resources = by_name(cfn_json.parse(JSON_FIXTURE, display_name="fixtures/secure_template.json"))
    assert resources["JsonBucket"].resource_type == "aws_s3_bucket"
    assert resources["JsonBucket"].source_format is IaCFormat.CLOUDFORMATION_JSON
    assert resources["JsonBucket"].attributes["BucketName"].origin == "Fn::Sub"
    assert resources["JsonVolume"].attributes["Encrypted"] is False
    assert resources["JsonFunction"].resource_type == "aws_lambda_function"  # fallback convention
    for r in resources.values():
        assert declared_line_contains(JSON_FIXTURE, r.source_line, f'"{r.name}"')


def test_yaml_and_json_normalise_to_the_same_shape(cfn_yaml, cfn_json, tmp_path):
    yaml_file = tmp_path / "t.yaml"
    yaml_file.write_text(
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n"
        "    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Ref Name\n",
        encoding="utf-8",
    )
    json_file = tmp_path / "t.json"
    json_file.write_text(
        '{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"B": '
        '{"Type": "AWS::S3::Bucket", "Properties": {"BucketName": {"Ref": "Name"}}}}}',
        encoding="utf-8",
    )
    (y,), (j,) = cfn_yaml.parse(yaml_file), cfn_json.parse(json_file)
    assert y.attributes == j.attributes and y.resource_type == j.resource_type


def test_json_syntax_error(cfn_json, tmp_path):
    f = tmp_path / "bad.json"
    f.write_text('{"AWSTemplateFormatVersion": "2010-09-09", "Resources": {,}}', encoding="utf-8")
    with pytest.raises(ParseError, match="Invalid JSON") as exc:
        cfn_json.parse(f)
    assert exc.value.line == 1 and exc.value.column is not None
