"""Immutable value objects shared across the domain (standard library only)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class CloudProvider(StrEnum):
    """Cloud provider a resource belongs to."""

    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    GENERIC = "generic"


class IaCFormat(StrEnum):
    """Infrastructure-as-code source format a resource was parsed from."""

    TERRAFORM = "terraform"
    CLOUDFORMATION_YAML = "cloudformation_yaml"
    CLOUDFORMATION_JSON = "cloudformation_json"


_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Severity(StrEnum):
    """Finding severity, ordered from INFO (lowest) to CRITICAL (highest)."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric order (info=0 ... critical=4) for comparisons and sorting."""
        return _SEVERITY_RANK[self.value]

    def at_least(self, other: Severity) -> bool:
        """True if this severity is the same as or more severe than ``other``."""
        return self.rank >= other.rank


class ScanStatus(StrEnum):
    """Lifecycle state of a scan."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class UnresolvedValue:
    """A value that cannot be determined statically from the IaC source.

    Examples: Terraform ``var.cidr`` / ``"web-${var.env}"`` / ``jsonencode(...)``, or
    CloudFormation ``!Ref Env`` / ``!Sub ...`` / ``!GetAtt Bucket.Arn``. Parsers keep the
    original expression text so rules can report "unknown" instead of guessing.

    ``origin`` names the construct, e.g. ``"terraform"``, ``"Ref"`` or ``"Fn::Sub"``.
    """

    expression: str
    origin: str

    def __post_init__(self) -> None:
        if not isinstance(self.expression, str) or not self.expression:
            raise ValueError("UnresolvedValue.expression must be a non-empty string")
        if not isinstance(self.origin, str) or not self.origin:
            raise ValueError("UnresolvedValue.origin must be a non-empty string")

    def __str__(self) -> str:
        return self.expression
