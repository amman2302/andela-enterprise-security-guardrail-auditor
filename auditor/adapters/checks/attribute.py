"""Configurable single-attribute boolean checks (RDS public access, RDS/EBS encryption).

Each instance knows its Terraform and CloudFormation attribute names, which value is the
violation and what a missing attribute means (the provider default), so the engine needs no
resource-specific branches.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from auditor.adapters.checks.access import MISSING, as_bool, attr
from auditor.adapters.checks.base import BaseCheck
from auditor.domain.evaluation import CheckOutcome, CheckResult, EvaluationContext
from auditor.domain.resource import Resource
from auditor.domain.value_objects import UnresolvedValue


class BooleanAttributeCheck(BaseCheck):
    """FAIL when the attribute equals ``violating_value`` (or is missing and
    ``missing_is_violation``); UNKNOWN when unresolved."""

    def __init__(
        self,
        *,
        name: str,
        description: str,
        terraform_attribute: str,
        cloudformation_attribute: str,
        violating_value: bool,
        missing_is_violation: bool,
        violation_message: str,
        missing_message: str,
        unknown_if: Callable[[Resource], str | None] | None = None,
    ) -> None:
        self._name, self._description = name, description
        self._tf, self._cfn = terraform_attribute, cloudformation_attribute
        self._violating, self._missing_bad = violating_value, missing_is_violation
        self._violation_message, self._missing_message = violation_message, missing_message
        self._unknown_if = unknown_if

    @property
    def name(self) -> str:
        return self._name

    @property
    def description(self) -> str:
        return self._description

    def check_resource(
        self, resource: Resource, context: EvaluationContext, params: dict[str, Any]
    ) -> CheckResult | None:
        raw = attr(resource, self._tf, self._cfn)
        attribute = (
            self._cfn if resource.source_format.value.startswith("cloudformation") else self._tf
        )
        value = as_bool(raw)
        if isinstance(value, UnresolvedValue):
            return CheckResult(
                CheckOutcome.UNKNOWN, resource, f"'{attribute}' cannot be resolved statically."
            )
        if value is self._violating:
            return CheckResult(
                CheckOutcome.FAIL,
                resource,
                self._violation_message,
                {"attribute": attribute, "value": value},
            )
        if value is None and self._missing_bad:
            reason = self._unknown_if(resource) if self._unknown_if else None
            if reason:
                return CheckResult(CheckOutcome.UNKNOWN, resource, reason)
            return CheckResult(
                CheckOutcome.FAIL,
                resource,
                self._missing_message,
                {"attribute": attribute, "value": None if raw is MISSING else "non-boolean"},
            )
        return None


def rds_public_access_check() -> BooleanAttributeCheck:
    return BooleanAttributeCheck(
        name="rds_public_access",
        description="RDS instance is publicly accessible.",
        terraform_attribute="publicly_accessible",
        cloudformation_attribute="PubliclyAccessible",
        violating_value=True,
        missing_is_violation=False,  # provider default is private
        violation_message="Database instance is publicly accessible.",
        missing_message="",
    )


def _rds_unknown(resource: Resource) -> str | None:
    engine = resource.attributes.get("engine", resource.attributes.get("Engine"))
    if isinstance(engine, str) and engine.lower().startswith("aurora"):
        return "Aurora storage encryption is set on the DB cluster, not the instance."
    for key in (
        "snapshot_identifier",
        "DBSnapshotIdentifier",
        "replicate_source_db",
        "SourceDBInstanceIdentifier",
    ):
        if key in resource.attributes:
            return "Encryption is inherited from the source snapshot/instance."
    return None


def rds_storage_encryption_check() -> BooleanAttributeCheck:
    return BooleanAttributeCheck(
        name="rds_storage_encryption",
        description="RDS instance storage encryption is disabled or not set.",
        terraform_attribute="storage_encrypted",
        cloudformation_attribute="StorageEncrypted",
        violating_value=False,
        missing_is_violation=True,  # provider default is unencrypted
        violation_message="Database storage encryption is disabled.",
        missing_message="Database storage encryption is not set (defaults to unencrypted).",
        unknown_if=_rds_unknown,
    )


def _ebs_unknown(resource: Resource) -> str | None:
    if any(k in resource.attributes for k in ("snapshot_id", "SnapshotId")):
        return "Encryption is inherited from the source snapshot."
    return None


def ebs_encryption_check() -> BooleanAttributeCheck:
    return BooleanAttributeCheck(
        name="ebs_encryption",
        description="EBS volume encryption is disabled or not set.",
        terraform_attribute="encrypted",
        cloudformation_attribute="Encrypted",
        violating_value=False,
        missing_is_violation=True,
        violation_message="EBS volume encryption is disabled.",
        missing_message="EBS volume encryption is not set (relies on the account default, "
        "which static analysis cannot see).",
        unknown_if=_ebs_unknown,
    )
