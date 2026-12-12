"""Pure mapping between domain objects and ORM rows (no session access)."""

from __future__ import annotations

from typing import Any

from auditor.adapters.persistence.models import (
    FindingRow,
    PolicyRuleRow,
    PolicySnapshotRow,
    ScanRow,
)
from auditor.domain.finding import Finding
from auditor.domain.policy import CheckSpec, FixGuidance, FrameworkMapping, Policy, Rule
from auditor.domain.risk import (
    FileBreakdown,
    GateResult,
    RiskAssessment,
    RuleBreakdown,
    SeverityBreakdown,
)
from auditor.domain.scan import Scan
from auditor.domain.value_objects import ScanStatus, Severity

# --- findings ---------------------------------------------------------------------------


def finding_to_row(f: Finding) -> FindingRow:
    return FindingRow(
        id=f.finding_id,
        scan_id=f.scan_id,
        rule_id=f.rule_id,
        rule_version=f.rule_version,
        title=f.title,
        severity=f.severity.value,
        severity_rank=f.severity.rank,
        provider=f.provider,
        resource_type=f.resource_type,
        resource_name=f.resource_name,
        resource_id=f.resource_id,
        file=f.source_file,
        line=f.source_line,
        message=f.message,
        rationale=f.rationale,
        remediation=f.remediation,
        frameworks=[{"framework": m.framework, "control": m.control} for m in f.frameworks],
        fix_guidance=f.fix_guidance,
        fix_snippet=f.fix_snippet,
        evidence=dict(f.evidence),
        detected_at=f.detected_at,
    )


def row_to_finding(r: FindingRow) -> Finding:
    return Finding(
        finding_id=r.id,
        scan_id=r.scan_id,
        rule_id=r.rule_id,
        rule_version=r.rule_version,
        title=r.title,
        severity=Severity(r.severity),
        resource_type=r.resource_type,
        resource_name=r.resource_name,
        provider=r.provider,
        source_file=r.file,
        message=r.message,
        rationale=r.rationale,
        remediation=r.remediation,
        detected_at=r.detected_at,
        resource_id=r.resource_id,
        source_line=r.line,
        frameworks=tuple(FrameworkMapping(m["framework"], m["control"]) for m in r.frameworks),
        fix_guidance=r.fix_guidance,
        fix_snippet=r.fix_snippet,
        evidence=dict(r.evidence),
    )


# --- scans ------------------------------------------------------------------------------


def _risk_to_summary(risk: RiskAssessment) -> dict[str, Any]:
    return {
        "method": risk.method,
        "k": risk.k,
        "weighted_total": risk.weighted_total,
        "gate": {
            "passed": risk.gate.passed,
            "reasons": list(risk.gate.reasons),
            "max_score": risk.gate.max_score,
            "fail_on_severity": risk.gate.fail_on_severity.value
            if risk.gate.fail_on_severity
            else None,
        },
        "by_severity": [
            [b.severity.value, b.count, b.weight, b.weighted] for b in risk.by_severity
        ],
        "by_file": [[b.source_file, b.count, b.weighted] for b in risk.by_file],
        "by_rule": [
            [b.rule_id, b.severity.value, b.weight, b.count, b.weighted] for b in risk.by_rule
        ],
    }


def _summary_to_risk(score: int, grade: str, data: dict[str, Any]) -> RiskAssessment:
    gate = data["gate"]
    return RiskAssessment(
        score=score,
        grade=grade,
        weighted_total=float(data["weighted_total"]),
        gate=GateResult(
            passed=bool(gate["passed"]),
            reasons=tuple(gate["reasons"]),
            max_score=gate["max_score"],
            fail_on_severity=Severity(gate["fail_on_severity"])
            if gate["fail_on_severity"]
            else None,
        ),
        by_severity=tuple(
            SeverityBreakdown(Severity(s), c, w, t) for s, c, w, t in data["by_severity"]
        ),
        by_file=tuple(FileBreakdown(f, c, t) for f, c, t in data["by_file"]),
        by_rule=tuple(RuleBreakdown(r, Severity(s), w, c, t) for r, s, w, c, t in data["by_rule"]),
        k=float(data["k"]),
        method=str(data["method"]),
    )


def apply_scan_to_row(scan: Scan, row: ScanRow) -> ScanRow:
    risk = scan.risk
    counts = {s.value: 0 for s in Severity}
    for f in scan.findings:
        counts[f.severity.value] += 1
    row.id = scan.scan_id
    row.created_at = scan.created_at
    row.started_at = scan.started_at
    row.completed_at = scan.completed_at
    row.source_name = scan.source_name
    row.triggered_by = scan.triggered_by
    row.status = scan.status.value
    row.file_count = scan.file_count
    row.resource_count = scan.resource_count
    row.finding_count = len(scan.findings)
    row.unknown_count = scan.unknown_count
    row.risk_score = risk.score if risk else None
    row.grade = risk.grade if risk else None
    row.gate_status = ("pass" if risk.gate.passed else "fail") if risk else None
    row.policy_version = scan.policy_version
    row.policy_digest = scan.policy_digest or None
    row.summary = {
        "severity_counts": counts,
        "errors": list(scan.errors),
        "risk": _risk_to_summary(risk) if risk else None,
    }
    return row


def row_to_scan(row: ScanRow, findings: list[Finding] | None = None) -> Scan:
    summary = row.summary or {}
    risk_data = summary.get("risk")
    risk = (
        _summary_to_risk(row.risk_score, row.grade, risk_data)
        if risk_data and row.risk_score is not None and row.grade
        else None
    )
    return Scan(
        scan_id=row.id,
        source_name=row.source_name,
        triggered_by=row.triggered_by,
        created_at=row.created_at,
        status=ScanStatus(row.status),
        policy_version=row.policy_version,
        policy_digest=row.policy_digest or "",
        file_count=row.file_count,
        resource_count=row.resource_count,
        findings=list(findings or []),
        risk=risk,
        errors=list(summary.get("errors", [])),
        unknown_count=row.unknown_count,
        started_at=row.started_at,
        completed_at=row.completed_at,
    )


def severity_counts(row: ScanRow) -> dict[Severity, int]:
    raw = (row.summary or {}).get("severity_counts", {})
    return {s: int(raw.get(s.value, 0)) for s in Severity}


# --- policies ---------------------------------------------------------------------------


def rule_definition(rule: Rule) -> dict[str, Any]:
    return {
        "rationale": rule.rationale,
        "remediation": rule.remediation,
        "parameters": dict(rule.check.parameters),
        "frameworks": [{"framework": m.framework, "control": m.control} for m in rule.frameworks],
        "fix": {
            "guidance": rule.fix.guidance,
            "snippet": rule.fix.snippet,
            "language": rule.fix.snippet_language,
        }
        if rule.fix
        else None,
    }


def rule_to_row(rule: Rule, position: int) -> PolicyRuleRow:
    return PolicyRuleRow(
        rule_id=rule.rule_id,
        position=position,
        version=rule.version,
        enabled=rule.enabled,
        severity=rule.severity.value,
        provider=rule.provider,
        resource_type=rule.resource_type,
        check_name=rule.check.name,
        title=rule.title,
        definition=rule_definition(rule),
    )


def row_to_rule(row: PolicyRuleRow) -> Rule:
    d = row.definition
    fix = d.get("fix")
    return Rule(
        rule_id=row.rule_id,
        title=row.title,
        enabled=row.enabled,
        severity=Severity(row.severity),
        provider=row.provider,
        resource_type=row.resource_type,
        check=CheckSpec(row.check_name, dict(d.get("parameters", {}))),
        rationale=d["rationale"],
        remediation=d["remediation"],
        version=row.version,
        frameworks=tuple(
            FrameworkMapping(m["framework"], m["control"]) for m in d.get("frameworks", [])
        ),
        fix=FixGuidance(fix["guidance"], fix.get("snippet"), fix.get("language")) if fix else None,
    )


def row_to_policy(row: PolicySnapshotRow) -> Policy:
    return Policy(
        name=row.name,
        version=row.version,
        rules=tuple(row_to_rule(r) for r in row.rules),
        digest=row.digest,
    )
