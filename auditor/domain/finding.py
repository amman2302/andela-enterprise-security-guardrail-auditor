"""Finding: the result of a rule failing against a resource (or against the scan as a whole).

Evidence is a small mapping of *safe metadata* (attribute paths, ports, CIDRs, counts,
detector kinds). It must never contain secret values; the secret check only ever sees
redaction metadata, and evidence strings are length-capped.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from auditor.domain._validation import (
    require_aware,
    require_identifier,
    require_optional_line,
    require_text,
)
from auditor.domain.policy import FrameworkMapping, Rule
from auditor.domain.resource import Resource
from auditor.domain.services.redaction import REDACTED
from auditor.domain.value_objects import Severity

#: ``source_file`` used for scan-scoped findings such as "no CloudTrail declared".
SCAN_SCOPE = "(all scanned files)"
EvidenceValue = str | int | float | bool | None
_EVIDENCE_KEY = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_MAX_EVIDENCE_ITEMS = 20
_MAX_EVIDENCE_TEXT = 300


def stable_finding_id(scan_id: str, rule_id: str, subject: str) -> str:
    """Deterministic id: one finding per (scan, rule, resource or scope)."""
    key = f"{scan_id}|{rule_id}|{subject}"
    return "fnd_" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:20]


def _safe_evidence(evidence: Mapping[str, EvidenceValue]) -> dict[str, EvidenceValue]:
    if len(evidence) > _MAX_EVIDENCE_ITEMS:
        raise ValueError(f"evidence may hold at most {_MAX_EVIDENCE_ITEMS} items")
    out: dict[str, EvidenceValue] = {}
    for key, value in evidence.items():
        if not isinstance(key, str) or not _EVIDENCE_KEY.match(key):
            raise ValueError(f"evidence key must be lower_snake_case (got {key!r})")
        if value is not None and not isinstance(value, str | int | float | bool):
            raise TypeError(f"evidence[{key}] must be a scalar")
        if isinstance(value, str):
            if REDACTED in value:
                raise ValueError("evidence must not carry redacted secret values")
            value = value[:_MAX_EVIDENCE_TEXT]
        out[key] = value
    return out


@dataclass(frozen=True, slots=True)
class Finding:
    """A failed control. ``resource_id`` is ``None`` for scan-scoped findings."""

    finding_id: str
    scan_id: str
    rule_id: str
    rule_version: str
    title: str
    severity: Severity
    resource_type: str
    resource_name: str
    provider: str
    source_file: str
    message: str
    rationale: str
    remediation: str
    detected_at: datetime
    resource_id: str | None = None
    source_line: int | None = None
    frameworks: tuple[FrameworkMapping, ...] = ()
    fix_guidance: str | None = None
    fix_snippet: str | None = None
    evidence: Mapping[str, EvidenceValue] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in (
            "finding_id",
            "scan_id",
            "rule_id",
            "rule_version",
            "title",
            "resource_name",
            "provider",
            "source_file",
            "message",
            "rationale",
            "remediation",
        ):
            require_text(getattr(self, name), name, 4096)
        if self.resource_type != "*":
            require_identifier(self.resource_type, "resource_type")
        if not isinstance(self.severity, Severity):
            raise TypeError("severity must be a Severity")
        require_aware(self.detected_at, "detected_at")
        require_optional_line(self.source_line, "source_line")
        object.__setattr__(self, "evidence", _safe_evidence(self.evidence))

    @property
    def is_scan_scoped(self) -> bool:
        return self.resource_id is None

    @property
    def resource_address(self) -> str:
        return f"{self.resource_type}.{self.resource_name}"

    @classmethod
    def from_rule(
        cls,
        *,
        scan_id: str,
        rule: Rule,
        resource: Resource | None,
        message: str,
        detected_at: datetime,
        evidence: Mapping[str, EvidenceValue] | None = None,
    ) -> Finding:
        """Create a finding for ``rule``; ``resource=None`` makes it scan-scoped."""
        if resource is None:
            subject, rtype, rname = SCAN_SCOPE, rule.resource_type, "(not declared)"
            provider, file, line, rid = rule.provider, SCAN_SCOPE, None, None
        else:
            subject, rtype, rname = resource.resource_id, resource.resource_type, resource.name
            provider, file = resource.provider.value, resource.source_file
            line, rid = resource.source_line, resource.resource_id
        return cls(
            finding_id=stable_finding_id(scan_id, rule.rule_id, subject),
            scan_id=scan_id,
            rule_id=rule.rule_id,
            rule_version=rule.version,
            title=rule.title,
            severity=rule.severity,
            resource_id=rid,
            resource_type=rtype,
            resource_name=rname,
            provider=provider,
            source_file=file,
            source_line=line,
            message=message,
            rationale=rule.rationale,
            remediation=rule.remediation,
            frameworks=rule.frameworks,
            fix_guidance=rule.fix.guidance if rule.fix else None,
            fix_snippet=rule.fix.snippet if rule.fix else None,
            detected_at=detected_at,
            evidence=dict(evidence or {}),
        )
