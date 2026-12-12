"""Normalised infrastructure resource, the unit the policy engine evaluates."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from auditor.domain._validation import (
    require_identifier,
    require_optional_line,
    require_text,
)
from auditor.domain.services.redaction import SecretHit
from auditor.domain.value_objects import CloudProvider, IaCFormat

#: JSON-like attribute value: str | int | float | bool | None | UnresolvedValue | list | dict
AttributeValue = Any


def stable_resource_id(
    source_format: IaCFormat, source_file: str, resource_type: str, name: str
) -> str:
    """Deterministic id: same file, type and name always give the same id across runs."""
    key = "|".join((source_format.value, source_file, resource_type, name))
    return "res_" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:20]


@dataclass(frozen=True, slots=True)
class Resource:
    """A cloud-agnostic resource parsed from IaC.

    Attributes:
        resource_id: stable id derived from format, file, type and name.
        provider: owning cloud provider.
        resource_type: normalised type (see ``resource_types``), e.g. ``aws_rds_instance``.
        name: logical name (Terraform resource name / CloudFormation logical id).
        attributes: source properties; unresolvable expressions are ``UnresolvedValue`` and
            secret values are already redacted.
        source_file: path as presented to the parser (relative to the scan root when known).
        source_format: format the resource came from.
        native_type: type exactly as written in the source (``aws_db_instance``,
            ``AWS::RDS::DBInstance``).
        source_line: 1-based declaration line, or ``None`` when it cannot be determined.
        secret_hits: metadata about values redacted during parsing (never the values).
    """

    resource_id: str
    provider: CloudProvider
    resource_type: str
    name: str
    attributes: Mapping[str, AttributeValue]
    source_file: str
    source_format: IaCFormat
    native_type: str
    source_line: int | None = None
    tags: Mapping[str, str] = field(default_factory=dict)
    secret_hits: tuple[SecretHit, ...] = ()

    def __post_init__(self) -> None:
        require_text(self.resource_id, "resource_id", 64)
        if not isinstance(self.provider, CloudProvider):
            raise TypeError("provider must be a CloudProvider")
        if not isinstance(self.source_format, IaCFormat):
            raise TypeError("source_format must be an IaCFormat")
        require_identifier(self.resource_type, "resource_type")
        require_text(self.name, "name", 256)
        require_text(self.source_file, "source_file", 1024)
        require_text(self.native_type, "native_type", 256)
        require_optional_line(self.source_line, "source_line")
        if not isinstance(self.attributes, Mapping):
            raise TypeError("attributes must be a mapping")
        if not isinstance(self.tags, Mapping):
            raise TypeError("tags must be a mapping")

    @classmethod
    def create(
        cls,
        *,
        provider: CloudProvider,
        resource_type: str,
        name: str,
        attributes: Mapping[str, AttributeValue],
        source_file: str,
        source_format: IaCFormat,
        native_type: str,
        source_line: int | None = None,
        tags: Mapping[str, str] | None = None,
        secret_hits: tuple[SecretHit, ...] = (),
    ) -> Resource:
        """Build a resource and compute its stable id."""
        return cls(
            resource_id=stable_resource_id(source_format, source_file, resource_type, name),
            provider=provider,
            resource_type=resource_type,
            name=name,
            attributes=dict(attributes),
            source_file=source_file,
            source_format=source_format,
            native_type=native_type,
            source_line=source_line,
            tags=dict(tags or {}),
            secret_hits=tuple(secret_hits),
        )

    @property
    def address(self) -> str:
        """Human-friendly address, e.g. ``aws_s3_bucket.logs``."""
        return f"{self.resource_type}.{self.name}"
