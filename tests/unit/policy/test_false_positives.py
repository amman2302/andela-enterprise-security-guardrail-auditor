"""False-positive safety: secure-but-similar configurations must not raise findings."""

from __future__ import annotations

import pytest

from .conftest import CFN_HEADER, rule_ids

TF_CASES = {
    "private ACL": ('resource "aws_s3_bucket" "b" {\n  acl = "private"\n}\n', "AWS-S3-001"),
    "bucket-owner-full-control": (
        'resource "aws_s3_bucket" "b" {\n  acl = "bucket-owner-full-control"\n}\n',
        "AWS-S3-001",
    ),
    "public principal with condition": (
        """
resource "aws_s3_bucket" "b" {
  bucket = "b"
  policy = <<P
{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
  "Resource": "arn:aws:s3:::b/*",
  "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-123"}}}]}
P
}
""",
        "AWS-S3-001",
    ),
    "deny statement with public principal": (
        """
resource "aws_s3_bucket" "b" {
  bucket = "b"
  policy = <<P
{"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
  "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
P
}
""",
        "AWS-S3-001",
    ),
    "SSH from private CIDR": (
        """
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8", "172.16.0.0/12"]
  }
}
""",
        "AWS-EC2-001",
    ),
    "port 2222 public": (
        """
resource "aws_security_group" "sg" {
  ingress {
    from_port   = 2222
    to_port     = 2222
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
        "AWS-EC2-001",
    ),
    "public egress all ports": (
        """
resource "aws_security_group" "sg" {
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
        "AWS-EC2-003",
    ),
    "standalone egress rule on 22": (
        """
resource "aws_security_group" "sg" {
  name = "x"
}
resource "aws_security_group_rule" "out" {
  type              = "egress"
  security_group_id = aws_security_group.sg.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}
""",
        "AWS-EC2-001",
    ),
    "rule linked to another group": (
        """
resource "aws_security_group" "a" {
  name = "a"
}
resource "aws_security_group" "b" {
  name = "b"
}
resource "aws_security_group_rule" "ssh_b" {
  type              = "ingress"
  security_group_id = aws_security_group.b.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}
""",
        "AWS-EC2-002",
    ),
    "RDS private by default": (
        """
resource "aws_db_instance" "db" {
  engine            = "postgres"
  storage_encrypted = true
}
""",
        "AWS-RDS-001",
    ),
    "IAM Deny */*": (
        """
resource "aws_iam_policy" "p" {
  policy = <<P
{"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
P
}
""",
        "AWS-IAM-001",
    ),
    "IAM s3:* on a specific bucket": (
        """
resource "aws_iam_policy" "p" {
  policy = <<P
{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b/*"}]}
P
}
""",
        "AWS-IAM-001",
    ),
    "IAM read-only * resource": (
        """
resource "aws_iam_policy" "p" {
  policy = <<P
{"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*"], "Resource": "*"}]}
P
}
""",
        "AWS-IAM-001",
    ),
}

SECRET_SAFE_TF = {
    "variable reference": 'resource "aws_db_instance" "db" {\n  password = var.db_password\n}\n',
    "interpolated reference": (
        'resource "aws_db_instance" "db" {\n  password = "${var.prefix}-pw"\n}\n'
    ),
    "placeholder": 'resource "aws_db_instance" "db" {\n  password = "changeme"\n}\n',
    "angle placeholder": 'resource "aws_db_instance" "db" {\n  password = "<password>"\n}\n',
    "short value": 'resource "aws_db_instance" "db" {\n  password = "abc"\n}\n',
    "password_length setting": (
        'resource "aws_iam_account_password_policy" "p" {\n'
        "  minimum_password_length = 14\n  password_reuse_prevention = 24\n}\n"
    ),
    "secret name": ('resource "aws_secretsmanager_secret" "s" {\n  name = "prod/db/password"\n}\n'),
    "kms key id": (
        'resource "aws_secretsmanager_secret" "s" {\n'
        '  secret_kms_key_id = "arn:aws:kms:eu-west-1:111122223333:key/abcd"\n}\n'
    ),
    "managed master password": (
        'resource "aws_db_instance" "db" {\n  manage_master_user_password = true\n'
        "  storage_encrypted = true\n}\n"
    ),
    "token ttl": 'resource "aws_x" "y" {\n  token_ttl = "3600"\n}\n',
}


@pytest.mark.parametrize("name", sorted(TF_CASES))
def test_terraform_lookalikes_do_not_fire(scan, name):
    text, rule_id = TF_CASES[name]
    assert rule_id not in rule_ids(scan(text))


@pytest.mark.parametrize("name", sorted(SECRET_SAFE_TF))
def test_secret_lookalikes_do_not_fire(scan, name):
    assert "GEN-SEC-001" not in rule_ids(scan(SECRET_SAFE_TF[name]))


def test_cloudformation_ref_password_and_dynamic_reference(scan):
    text = """AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  DbPassword: {Type: String, NoEcho: true}
Resources:
  A:
    Type: AWS::RDS::DBInstance
    Properties:
      StorageEncrypted: true
      MasterUserPassword: !Ref DbPassword
  B:
    Type: AWS::RDS::DBInstance
    Properties:
      StorageEncrypted: true
      MasterUserPassword: !Sub "{{resolve:secretsmanager:${Secret}:SecretString:password}}"
"""
    assert "GEN-SEC-001" not in rule_ids(scan(text, ".yaml"))


def test_cloudformation_security_group_ingress_for_other_group(scan):
    text = (
        CFN_HEADER
        + """  A:
    Type: AWS::EC2::SecurityGroup
    Properties: {GroupDescription: a}
  B:
    Type: AWS::EC2::SecurityGroup
    Properties: {GroupDescription: b}
  RuleForB:
    Type: AWS::EC2::SecurityGroupIngress
    Properties: {GroupId: !Ref B, IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/0}
"""
    )
    hits = [f for f in scan(text, ".yaml").findings if f.rule_id == "AWS-EC2-001"]
    assert [f.resource_name for f in hits] == ["B"]
