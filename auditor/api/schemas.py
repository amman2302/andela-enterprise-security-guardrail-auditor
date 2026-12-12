"""Pydantic response/request models: the public API contract.

Domain objects are mapped here only (``from_domain`` helpers); handlers never return domain
or ORM objects directly.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from auditor.domain.finding import Finding
from auditor.domain.policy import Policy, Rule
from auditor.domain.scan import Scan
from auditor.domain.value_objects import Severity
from auditor.ports.outbound.repositories import TrendPoint

API_PREFIX = "/api/v1"


class SeverityName(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def to_domain(self) -> Severity:
        return Severity(self.value.lower())


class _Out(BaseModel):
    model_config = ConfigDict(frozen=True)


# --- errors --------------------------------------------------------------------------------


class ErrorDetail(_Out):
    field: str | None = Field(None, description="Request field the problem relates to.")
    message: str


class ErrorBody(_Out):
    code: str = Field(description="Stable machine-readable error code.", examples=["not_found"])
    message: str = Field(description="Human-readable, safe to display.")
    details: list[ErrorDetail] = []


class ErrorResponse(_Out):
    error: ErrorBody

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "error": {
                        "code": "unsafe_archive",
                        "message": "Archive entry '../etc/passwd.tf' escapes the archive "
                        "(path traversal).",
                        "details": [],
                    }
                }
            ]
        }
    )


# --- scans ---------------------------------------------------------------------------------


class GateOut(_Out):
    status: str = Field(description="'pass' or 'fail'.", examples=["fail"])
    reasons: list[str] = []
    max_score: int | None = None
    fail_on_severity: SeverityName | None = None


class SeverityBreakdownOut(_Out):
    severity: SeverityName
    count: int
    weight: float
    weighted: float


class FileBreakdownOut(_Out):
    file: str
    count: int
    weighted: float


class RuleBreakdownOut(_Out):
    rule_id: str
    severity: SeverityName
    count: int
    weighted: float


class RiskOut(_Out):
    score: int = Field(
        ge=0,
        le=100,
        description="0-100 prioritisation indicator (not a compliance percentage).",
        examples=[87],
    )
    grade: str = Field(examples=["F"])
    weighted_total: float
    k: float
    method: str
    gate: GateOut
    by_severity: list[SeverityBreakdownOut] = []
    by_file: list[FileBreakdownOut] = []
    by_rule: list[RuleBreakdownOut] = []


class ScanLinks(_Out):
    self: str
    findings: str
    sarif: str


class ScanSummary(_Out):
    id: str = Field(examples=["scan_3f2b9c0d4e5f4a6b8c9d0e1f2a3b4c5d"])
    created_at: datetime
    source_name: str = Field(examples=["payments-infra"])
    triggered_by: str = Field(examples=["api"])
    status: str = Field(examples=["completed"])
    file_count: int
    resource_count: int
    finding_count: int
    unknown_count: int = Field(description="Rule checks that could not be decided statically.")
    risk_score: int | None
    grade: str | None
    gate_status: str | None = Field(None, examples=["fail"])
    severity_counts: dict[SeverityName, int]
    links: ScanLinks

    @classmethod
    def from_domain(cls, scan: Scan) -> ScanSummary:
        return cls(**_summary_fields(scan))


def _summary_fields(scan: Scan) -> dict[str, Any]:
    risk = scan.risk
    counts = (
        {SeverityName(b.severity.name): b.count for b in risk.by_severity}
        if risk
        else {s: 0 for s in SeverityName}
    )
    base = f"{API_PREFIX}/scans/{scan.scan_id}"
    return {
        "id": scan.scan_id,
        "created_at": scan.created_at,
        "source_name": scan.source_name,
        "triggered_by": scan.triggered_by,
        "status": scan.status.value,
        "file_count": scan.file_count,
        "resource_count": scan.resource_count,
        "finding_count": risk.finding_count if risk else len(scan.findings),
        "unknown_count": scan.unknown_count,
        "risk_score": risk.score if risk else None,
        "grade": risk.grade if risk else None,
        "gate_status": ("pass" if risk.gate.passed else "fail") if risk else None,
        "severity_counts": counts,
        "links": ScanLinks(self=base, findings=f"{base}/findings", sarif=f"{base}/report.sarif"),
    }


class ScanDetail(ScanSummary):
    policy_version: str = Field(examples=["iac-security-baseline@1.0.0"])
    policy_digest: str
    started_at: datetime | None
    completed_at: datetime | None
    errors: list[str] = Field(
        description="Files that could not be parsed and other non-fatal problems. Safe to display."
    )
    risk: RiskOut | None

    @classmethod
    def from_domain(cls, scan: Scan) -> ScanDetail:
        risk = scan.risk
        risk_out = None
        if risk:
            risk_out = RiskOut(
                score=risk.score,
                grade=risk.grade,
                weighted_total=risk.weighted_total,
                k=risk.k,
                method=risk.method,
                gate=GateOut(
                    status="pass" if risk.gate.passed else "fail",
                    reasons=list(risk.gate.reasons),
                    max_score=risk.gate.max_score,
                    fail_on_severity=SeverityName(risk.gate.fail_on_severity.name)
                    if risk.gate.fail_on_severity
                    else None,
                ),
                by_severity=[
                    SeverityBreakdownOut(
                        severity=SeverityName(b.severity.name),
                        count=b.count,
                        weight=b.weight,
                        weighted=b.weighted,
                    )
                    for b in risk.by_severity
                ],
                by_file=[
                    FileBreakdownOut(file=b.source_file, count=b.count, weighted=b.weighted)
                    for b in risk.by_file
                ],
                by_rule=[
                    RuleBreakdownOut(
                        rule_id=b.rule_id,
                        severity=SeverityName(b.severity.name),
                        count=b.count,
                        weighted=b.weighted,
                    )
                    for b in risk.by_rule
                ],
            )
        return cls(
            **_summary_fields(scan),
            policy_version=scan.policy_version,
            policy_digest=scan.policy_digest,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
            errors=list(scan.errors),
            risk=risk_out,
        )


class Page(_Out):
    total: int
    limit: int
    offset: int


class ScanPage(Page):
    items: list[ScanSummary]


# --- findings ------------------------------------------------------------------------------


class FrameworkOut(_Out):
    framework: str
    control: str


class FindingOut(_Out):
    id: str
    scan_id: str
    rule_id: str = Field(examples=["AWS-EC2-001"])
    rule_version: str
    title: str
    severity: SeverityName
    provider: str
    resource_type: str = Field(examples=["aws_security_group"])
    resource_name: str
    resource_address: str = Field(examples=["aws_security_group.web"])
    file: str = Field(examples=["terraform/main.tf"])
    line: int | None = None
    message: str
    rationale: str
    remediation: str
    fix_guidance: str | None = None
    fix_snippet: str | None = None
    frameworks: list[FrameworkOut] = []
    evidence: dict[str, str | int | float | bool | None] = Field(
        default_factory=dict, description="Safe metadata only; never secret values."
    )
    detected_at: datetime

    @classmethod
    def from_domain(cls, f: Finding) -> FindingOut:
        return cls(
            id=f.finding_id,
            scan_id=f.scan_id,
            rule_id=f.rule_id,
            rule_version=f.rule_version,
            title=f.title,
            severity=SeverityName(f.severity.name),
            provider=f.provider,
            resource_type=f.resource_type,
            resource_name=f.resource_name,
            resource_address=f.resource_address,
            file=f.source_file,
            line=f.source_line,
            message=f.message,
            rationale=f.rationale,
            remediation=f.remediation,
            fix_guidance=f.fix_guidance,
            fix_snippet=f.fix_snippet,
            frameworks=[
                FrameworkOut(framework=m.framework, control=m.control) for m in f.frameworks
            ],
            evidence=dict(f.evidence),
            detected_at=f.detected_at,
        )


class FindingPage(Page):
    items: list[FindingOut]


# --- rules ---------------------------------------------------------------------------------


class RuleOut(_Out):
    id: str
    title: str
    enabled: bool
    severity: SeverityName
    provider: str
    resource_type: str
    check: str
    parameters: dict[str, Any]
    rationale: str
    remediation: str
    fix_guidance: str | None = None
    frameworks: list[FrameworkOut] = []
    version: str

    @classmethod
    def from_domain(cls, r: Rule) -> RuleOut:
        return cls(
            id=r.rule_id,
            title=r.title,
            enabled=r.enabled,
            severity=SeverityName(r.severity.name),
            provider=r.provider,
            resource_type=r.resource_type,
            check=r.check.name,
            parameters=dict(r.check.parameters),
            rationale=r.rationale,
            remediation=r.remediation,
            fix_guidance=r.fix.guidance if r.fix else None,
            frameworks=[
                FrameworkOut(framework=m.framework, control=m.control) for m in r.frameworks
            ],
            version=r.version,
        )


class RulesResponse(_Out):
    policy_name: str = Field(examples=["iac-security-baseline"])
    policy_version: str = Field(examples=["1.0.0"])
    policy_digest: str
    total: int
    rules: list[RuleOut]

    @classmethod
    def from_domain(cls, policy: Policy) -> RulesResponse:
        return cls(
            policy_name=policy.name,
            policy_version=policy.version,
            policy_digest=policy.digest,
            total=len(policy.rules),
            rules=[RuleOut.from_domain(r) for r in policy.rules],
        )


# --- stats ---------------------------------------------------------------------------------


class TrendPointOut(_Out):
    scan_id: str
    created_at: datetime
    source_name: str
    risk_score: int
    grade: str
    gate_status: str
    finding_count: int
    severity_counts: dict[SeverityName, int]

    @classmethod
    def from_domain(cls, p: TrendPoint) -> TrendPointOut:
        return cls(
            scan_id=p.scan_id,
            created_at=p.created_at,
            source_name=p.source_name,
            risk_score=p.risk_score,
            grade=p.grade,
            gate_status="pass" if p.gate_passed else "fail",
            finding_count=p.finding_count,
            severity_counts={SeverityName(s.name): c for s, c in p.severity_counts.items()},
        )


class TrendResponse(_Out):
    source_name: str | None
    points: list[TrendPointOut] = Field(description="Completed scans, oldest first.")


# --- health --------------------------------------------------------------------------------


class HealthResponse(_Out):
    status: str = Field(examples=["ok"])
    version: str
    database: str = Field(examples=["ok"])
    auth_enabled: bool
