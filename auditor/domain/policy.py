"""Policy-as-code model.

Rules are **data** (loaded from YAML by an adapter); the logic of each rule lives in a named,
registered check implementation. A rule binds a check to a provider/resource type and supplies
parameters, severity, rationale, remediation, fix guidance and framework mappings.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from auditor.domain._validation import require_text
from auditor.domain.resource import Resource
from auditor.domain.value_objects import CloudProvider, Severity

ANY = "*"
_RULE_ID = re.compile(r"^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_CHECK_NAME = re.compile(r"^[a-z][a-z0-9_]*$")


@dataclass(frozen=True, slots=True)
class FrameworkMapping:
    """Reference to an external control, e.g. CIS AWS Foundations Benchmark 2.1.1."""

    framework: str
    control: str

    def __post_init__(self) -> None:
        require_text(self.framework, "framework", 200)
        require_text(self.control, "control", 100)

    def __str__(self) -> str:
        return f"{self.framework} {self.control}"


@dataclass(frozen=True, slots=True)
class FixGuidance:
    """Human-applied fix advice. The auditor never executes it or edits IaC files."""

    guidance: str
    snippet: str | None = None
    snippet_language: str | None = None

    def __post_init__(self) -> None:
        require_text(self.guidance, "fix.guidance", 4000)
        if self.snippet is not None and len(self.snippet) > 8000:
            raise ValueError("fix.snippet must be at most 8000 characters")


@dataclass(frozen=True, slots=True)
class CheckSpec:
    """Which registered check to run and with which parameters."""

    name: str
    parameters: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _CHECK_NAME.match(self.name):
            raise ValueError(f"check name must be lower_snake_case (got {self.name!r})")
        if not isinstance(self.parameters, Mapping):
            raise TypeError("check parameters must be a mapping")


@dataclass(frozen=True, slots=True)
class Rule:
    """A single, versioned security control."""

    rule_id: str
    title: str
    enabled: bool
    severity: Severity
    provider: str  # CloudProvider value or "*"
    resource_type: str  # normalised type or "*"
    check: CheckSpec
    rationale: str
    remediation: str
    version: str
    frameworks: tuple[FrameworkMapping, ...] = ()
    fix: FixGuidance | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not _RULE_ID.match(self.rule_id):
            raise ValueError(f"rule id must look like AWS-S3-001 (got {self.rule_id!r})")
        require_text(self.title, "title", 300)
        require_text(self.rationale, "rationale", 4000)
        require_text(self.remediation, "remediation", 4000)
        if not isinstance(self.version, str) or not _VERSION.match(self.version):
            raise ValueError(f"rule version must be MAJOR.MINOR.PATCH (got {self.version!r})")
        if not isinstance(self.severity, Severity):
            raise TypeError("severity must be a Severity")
        if self.provider != ANY and self.provider not in {p.value for p in CloudProvider}:
            raise ValueError(f"unknown provider {self.provider!r}")
        require_text(self.resource_type, "resource_type", 128)

    def applies_to(self, resource: Resource) -> bool:
        """Provider/type targeting; the only filtering the engine does."""
        provider_ok = self.provider == ANY or resource.provider.value == self.provider
        type_ok = self.resource_type == ANY or resource.resource_type == self.resource_type
        return provider_ok and type_ok


@dataclass(frozen=True, slots=True)
class Policy:
    """A versioned security baseline. ``digest`` fingerprints the source for audit history."""

    name: str
    version: str
    rules: tuple[Rule, ...] = ()
    digest: str = ""

    def __post_init__(self) -> None:
        ids = [r.rule_id for r in self.rules]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise ValueError(f"duplicate rule ids: {', '.join(duplicates)}")

    @property
    def enabled_rules(self) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if r.enabled)

    def get(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.rule_id == rule_id), None)
