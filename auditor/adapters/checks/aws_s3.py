"""S3 checks: public access, default encryption, versioning.

Terraform AWS provider v4+ models ACL/encryption/versioning/policy as separate resources
(``aws_s3_bucket_acl``, ``..._server_side_encryption_configuration``, ``..._versioning``,
``aws_s3_bucket_policy``) linked by ``bucket = aws_s3_bucket.<name>.id``; older code uses
inline blocks. Both styles are supported, as are CloudFormation properties and
``AWS::S3::BucketPolicy``.
"""

from __future__ import annotations

import json
from typing import Any

from auditor.adapters.checks.access import (
    MISSING,
    as_bool,
    as_list,
    attr,
    dig,
    is_cfn,
    related,
    short,
)
from auditor.adapters.checks.base import BaseCheck, Param, str_list
from auditor.domain.evaluation import CheckOutcome, CheckResult, EvaluationContext
from auditor.domain.resource import Resource
from auditor.domain.value_objects import UnresolvedValue

_TF_NAME_KEYS = ("bucket",)
_CFN_NAME_KEYS = ("BucketName",)


def _name_keys(resource: Resource) -> tuple[str, ...]:
    return _CFN_NAME_KEYS if is_cfn(resource) else _TF_NAME_KEYS


def _linked(context: EvaluationContext, bucket: Resource, resource_type: str) -> list[Resource]:
    link = ("Bucket",) if is_cfn(bucket) else ("bucket",)
    candidates = [
        r for r in context.of_type(resource_type) if r.source_format == bucket.source_format
    ]
    return related(candidates, bucket, link, _name_keys(bucket))


def _fail(resource: Resource, message: str, **evidence: Any) -> CheckResult:
    return CheckResult(CheckOutcome.FAIL, resource, message, evidence)


def _unknown(resource: Resource, message: str) -> CheckResult:
    return CheckResult(CheckOutcome.UNKNOWN, resource, message)


def _public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any(v == "*" or (isinstance(v, list) and "*" in v) for v in principal.values())
    return False


def _public_statements(document: Any) -> tuple[list[int], bool]:
    """(indexes of public Allow statements without Condition, undecidable?)."""
    if isinstance(document, UnresolvedValue):
        return [], True
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except ValueError:
            return [], True
    if not isinstance(document, dict):
        return [], document is not MISSING and document is not None
    public, unknown = [], False
    for i, stmt in enumerate(as_list(document.get("Statement"))):
        if not isinstance(stmt, dict):
            continue
        if isinstance(stmt.get("Principal"), UnresolvedValue):
            unknown = True
            continue
        if (
            stmt.get("Effect") == "Allow"
            and _public_principal(stmt.get("Principal"))
            and not stmt.get("Condition")
        ):
            public.append(i)
    return public, unknown


class S3PublicAccessCheck(BaseCheck):
    NAME = "s3_public_access"
    DESCRIPTION = "Bucket grants public access through a canned ACL or a bucket policy."
    PARAMETERS = {
        "public_acls": Param(
            (list,),
            [
                "public-read",
                "public-read-write",
                "authenticated-read",
                "PublicRead",
                "PublicReadWrite",
                "AuthenticatedRead",
            ],
            str_list,
            "Expected a list of ACL names.",
        ),
        "check_bucket_policy": Param((bool,), True, help="Expected true or false."),
    }

    def check_resource(
        self, resource: Resource, context: EvaluationContext, params: dict[str, Any]
    ) -> CheckResult | None:
        acl_values = [attr(resource, "acl", "AccessControl")]
        if not is_cfn(resource):
            acl_values += [
                a.attributes.get("acl", MISSING)
                for a in _linked(context, resource, "aws_s3_bucket_acl")
            ]
        undecided = False
        for acl in acl_values:
            if isinstance(acl, UnresolvedValue):
                undecided = True
            elif isinstance(acl, str) and acl in params["public_acls"]:
                return _fail(
                    resource,
                    f"Bucket uses the public canned ACL '{acl}'.",
                    attribute="AccessControl" if is_cfn(resource) else "acl",
                    acl=acl,
                )
        if params["check_bucket_policy"]:
            documents = [("policy", attr(resource, "policy", "__none__"))]
            for pol in _linked(context, resource, "aws_s3_bucket_policy"):
                documents.append((pol.address, attr(pol, "policy", "PolicyDocument")))
            for source, doc in documents:
                if doc is MISSING:
                    continue
                public, unknown = _public_statements(doc)
                undecided = undecided or unknown
                if public:
                    return _fail(
                        resource,
                        "Bucket policy allows access to any principal ('*') without a Condition.",
                        policy_source=source,
                        statement_index=public[0],
                    )
        if undecided:
            return _unknown(
                resource,
                "ACL or bucket policy depends on values that cannot be resolved statically.",
            )
        return None


class S3EncryptionCheck(BaseCheck):
    NAME = "s3_encryption"
    DESCRIPTION = "Bucket has no explicit default server-side encryption configuration."
    PARAMETERS = {
        "require_kms": Param((bool,), False, help="Expected true or false."),
    }

    def _algorithms(self, resource: Resource, context: EvaluationContext) -> list[Any] | None:
        if is_cfn(resource):
            enc = attr(resource, "", "BucketEncryption")
            if enc is MISSING:
                return None
            if isinstance(enc, UnresolvedValue):
                return [enc]
            rules = as_list(dig(enc, "ServerSideEncryptionConfiguration"))
            return [dig(r, "ServerSideEncryptionByDefault", "SSEAlgorithm") for r in rules] or None
        blocks = as_list(attr(resource, "server_side_encryption_configuration", ""))
        algos = [
            dig(b, "rule", "apply_server_side_encryption_by_default", "sse_algorithm")
            for b in blocks
        ]
        for cfg in _linked(context, resource, "aws_s3_bucket_server_side_encryption_configuration"):
            for rule in as_list(cfg.attributes.get("rule")):
                algos.append(dig(rule, "apply_server_side_encryption_by_default", "sse_algorithm"))
        return algos or None

    def check_resource(
        self, resource: Resource, context: EvaluationContext, params: dict[str, Any]
    ) -> CheckResult | None:
        algorithms = self._algorithms(resource, context)
        if algorithms is None:
            return _fail(
                resource,
                "No default server-side encryption configuration is declared for the bucket.",
                configured=False,
            )
        if any(isinstance(a, UnresolvedValue) for a in algorithms):
            return _unknown(resource, "Encryption algorithm cannot be resolved statically.")
        if params["require_kms"] and not any(
            isinstance(a, str) and a.startswith("aws:kms") for a in algorithms
        ):
            return _fail(
                resource,
                "Bucket encryption does not use AWS KMS.",
                configured=True,
                algorithm=short(algorithms[0]),
            )
        return None


class S3VersioningCheck(BaseCheck):
    NAME = "s3_versioning"
    DESCRIPTION = "Bucket versioning is disabled, suspended or not configured."

    def check_resource(
        self, resource: Resource, context: EvaluationContext, params: dict[str, Any]
    ) -> CheckResult | None:
        states: list[Any] = []
        if is_cfn(resource):
            status = dig(attr(resource, "", "VersioningConfiguration"), "Status")
            if status is not MISSING:
                states.append(status == "Enabled" if isinstance(status, str) else status)
        else:
            for block in as_list(attr(resource, "versioning", "")):
                states.append(as_bool(dig(block, "enabled")))
            for ver in _linked(context, resource, "aws_s3_bucket_versioning"):
                status = dig(ver.attributes.get("versioning_configuration"), "status")
                states.append(status == "Enabled" if isinstance(status, str) else status)
        if any(s is True for s in states):
            return None
        if any(isinstance(s, UnresolvedValue) for s in states):
            return _unknown(resource, "Versioning status cannot be resolved statically.")
        if not states:
            return _fail(resource, "Versioning is not configured for the bucket.", configured=False)
        return _fail(
            resource, "Versioning is disabled or suspended for the bucket.", configured=True
        )
