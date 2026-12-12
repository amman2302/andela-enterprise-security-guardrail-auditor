"""Built-in check adapters implementing ``CheckPort``.

All provider/resource-specific knowledge (attribute names per IaC format, Terraform split
resources, CloudFormation references) lives here, never in the policy engine.
"""

from __future__ import annotations

from auditor.adapters.checks.attribute import (
    ebs_encryption_check,
    rds_public_access_check,
    rds_storage_encryption_check,
)
from auditor.adapters.checks.aws_cloudtrail import CloudTrailEnabledCheck
from auditor.adapters.checks.aws_iam import IamWildcardCheck
from auditor.adapters.checks.aws_network import SecurityGroupPublicIngressCheck
from auditor.adapters.checks.aws_s3 import (
    S3EncryptionCheck,
    S3PublicAccessCheck,
    S3VersioningCheck,
)
from auditor.adapters.checks.base import BaseCheck
from auditor.adapters.checks.secrets import HardcodedSecretsCheck


def builtin_checks() -> list[BaseCheck]:
    """Fresh instances of every built-in check, ready to register."""
    return [
        S3PublicAccessCheck(),
        S3EncryptionCheck(),
        S3VersioningCheck(),
        SecurityGroupPublicIngressCheck(),
        rds_public_access_check(),
        rds_storage_encryption_check(),
        ebs_encryption_check(),
        IamWildcardCheck(),
        CloudTrailEnabledCheck(),
        HardcodedSecretsCheck(),
    ]


__all__ = ["BaseCheck", "builtin_checks"]
