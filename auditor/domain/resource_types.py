"""Normalised resource type conventions.

Convention: a normalised type is ``<provider>_<service>_<resource>`` in lower_snake_case,
following Terraform naming where it is unambiguous (``aws_s3_bucket``). Every IaC format
maps its native type onto this name, so one rule covers Terraform and CloudFormation.

- Terraform native types are used as-is, except documented aliases
  (``aws_db_instance`` -> ``aws_rds_instance``).
- CloudFormation types are mapped through ``CLOUDFORMATION_TYPE_MAP``.
- Unmapped types still get a deterministic name (``AWS::Lambda::Function`` ->
  ``aws_lambda_function``) but are not "supported", meaning no baseline rules target them yet.

Adding a type, or a provider such as Azure or GCP, means adding entries here and rules in
``rules/``; the evaluator and use cases do not change.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from auditor.domain.value_objects import CloudProvider, IaCFormat

AWS_S3_BUCKET = "aws_s3_bucket"
AWS_S3_BUCKET_POLICY = "aws_s3_bucket_policy"
AWS_S3_BUCKET_PUBLIC_ACCESS_BLOCK = "aws_s3_bucket_public_access_block"
AWS_S3_BUCKET_SSE_CONFIGURATION = "aws_s3_bucket_server_side_encryption_configuration"
AWS_S3_BUCKET_VERSIONING = "aws_s3_bucket_versioning"
AWS_S3_BUCKET_LOGGING = "aws_s3_bucket_logging"
AWS_SECURITY_GROUP = "aws_security_group"
AWS_SECURITY_GROUP_RULE = "aws_security_group_rule"
AWS_RDS_INSTANCE = "aws_rds_instance"
AWS_EBS_VOLUME = "aws_ebs_volume"
AWS_IAM_POLICY = "aws_iam_policy"
AWS_IAM_ROLE = "aws_iam_role"
AWS_CLOUDTRAIL = "aws_cloudtrail"
AWS_KMS_KEY = "aws_kms_key"


@dataclass(frozen=True, slots=True)
class ResourceTypeSpec:
    """Metadata for a supported normalised resource type."""

    name: str
    provider: CloudProvider
    category: str
    description: str


_SPECS = (
    ResourceTypeSpec(AWS_S3_BUCKET, CloudProvider.AWS, "storage", "S3 bucket"),
    ResourceTypeSpec(AWS_S3_BUCKET_POLICY, CloudProvider.AWS, "storage", "S3 bucket policy"),
    ResourceTypeSpec(
        AWS_S3_BUCKET_PUBLIC_ACCESS_BLOCK,
        CloudProvider.AWS,
        "storage",
        "S3 Block Public Access settings (Terraform split resource)",
    ),
    ResourceTypeSpec(
        AWS_S3_BUCKET_SSE_CONFIGURATION,
        CloudProvider.AWS,
        "storage",
        "S3 default encryption (Terraform split resource)",
    ),
    ResourceTypeSpec(
        AWS_S3_BUCKET_VERSIONING,
        CloudProvider.AWS,
        "storage",
        "S3 versioning (Terraform split resource)",
    ),
    ResourceTypeSpec(
        AWS_S3_BUCKET_LOGGING,
        CloudProvider.AWS,
        "storage",
        "S3 access logging (Terraform split resource)",
    ),
    ResourceTypeSpec(AWS_SECURITY_GROUP, CloudProvider.AWS, "network", "VPC security group"),
    ResourceTypeSpec(
        AWS_SECURITY_GROUP_RULE, CloudProvider.AWS, "network", "Stand-alone security group rule"
    ),
    ResourceTypeSpec(AWS_RDS_INSTANCE, CloudProvider.AWS, "database", "RDS database instance"),
    ResourceTypeSpec(AWS_EBS_VOLUME, CloudProvider.AWS, "storage", "EBS block volume"),
    ResourceTypeSpec(AWS_IAM_POLICY, CloudProvider.AWS, "identity", "IAM policy"),
    ResourceTypeSpec(AWS_IAM_ROLE, CloudProvider.AWS, "identity", "IAM role"),
    ResourceTypeSpec(AWS_CLOUDTRAIL, CloudProvider.AWS, "logging", "CloudTrail trail"),
    ResourceTypeSpec(AWS_KMS_KEY, CloudProvider.AWS, "encryption", "KMS key"),
)

SUPPORTED_RESOURCE_TYPES: dict[str, ResourceTypeSpec] = {s.name: s for s in _SPECS}

TERRAFORM_TYPE_ALIASES: dict[str, str] = {
    "aws_db_instance": AWS_RDS_INSTANCE,
}

CLOUDFORMATION_TYPE_MAP: dict[str, str] = {
    "AWS::S3::Bucket": AWS_S3_BUCKET,
    "AWS::S3::BucketPolicy": AWS_S3_BUCKET_POLICY,
    "AWS::EC2::SecurityGroup": AWS_SECURITY_GROUP,
    "AWS::EC2::SecurityGroupIngress": AWS_SECURITY_GROUP_RULE,
    "AWS::EC2::SecurityGroupEgress": AWS_SECURITY_GROUP_RULE,
    "AWS::RDS::DBInstance": AWS_RDS_INSTANCE,
    "AWS::EC2::Volume": AWS_EBS_VOLUME,
    "AWS::IAM::Policy": AWS_IAM_POLICY,
    "AWS::IAM::ManagedPolicy": AWS_IAM_POLICY,
    "AWS::IAM::Role": AWS_IAM_ROLE,
    "AWS::CloudTrail::Trail": AWS_CLOUDTRAIL,
    "AWS::KMS::Key": AWS_KMS_KEY,
}

_PROVIDER_PREFIXES: tuple[tuple[str, CloudProvider], ...] = (
    ("aws_", CloudProvider.AWS),
    ("azurerm_", CloudProvider.AZURE),
    ("azuread_", CloudProvider.AZURE),
    ("google_", CloudProvider.GCP),
)

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_NON_IDENT = re.compile(r"[^a-z0-9_]+")


def _snake(text: str) -> str:
    return _NON_IDENT.sub("_", _CAMEL_BOUNDARY.sub("_", text).lower()).strip("_")


def provider_for(native_type: str, source_format: IaCFormat) -> CloudProvider:
    """Derive the provider from a native type name."""
    if source_format is IaCFormat.TERRAFORM:
        for prefix, provider in _PROVIDER_PREFIXES:
            if native_type.startswith(prefix):
                return provider
        return CloudProvider.GENERIC
    return CloudProvider.AWS if native_type.startswith("AWS::") else CloudProvider.GENERIC


def normalize_resource_type(native_type: str, source_format: IaCFormat) -> str:
    """Map a native type to the normalised convention (deterministic, never raises)."""
    if source_format is IaCFormat.TERRAFORM:
        return TERRAFORM_TYPE_ALIASES.get(native_type, _snake(native_type) or "unknown")
    if native_type in CLOUDFORMATION_TYPE_MAP:
        return CLOUDFORMATION_TYPE_MAP[native_type]
    parts = [p for p in native_type.split("::") if p]
    if parts and parts[0] == "AWS":
        return "aws_" + "_".join(_snake(p) for p in parts[1:])
    if parts and parts[0] == "Custom":
        return "cfn_custom_" + "_".join(_snake(p) for p in parts[1:])
    return "cfn_" + ("_".join(_snake(p) for p in parts) or "unknown")


def is_supported(resource_type: str) -> bool:
    """True if baseline rules may target this normalised type."""
    return resource_type in SUPPORTED_RESOURCE_TYPES
