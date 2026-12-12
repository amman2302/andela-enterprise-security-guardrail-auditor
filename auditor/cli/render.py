"""Rendering of scans for the CLI: Rich tables for people, JSON for machines."""

from __future__ import annotations

from typing import Any

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from auditor.domain.finding import Finding
from auditor.domain.scan import Scan
from auditor.domain.value_objects import Severity

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on dark_red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}
GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "dark_orange", "F": "bold red"}
DISCLAIMER = (
    "Risk score is a prioritisation indicator, not a compliance percentage. "
    "Fixes are recommendations only; nothing was changed."
)


def _ordered(findings: tuple[Finding, ...] | list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.rule_id, f.source_file, f.source_line or 0),
    )


def scan_to_dict(scan: Scan) -> dict[str, Any]:
    """Stable JSON document for ``--format json`` (schema ``guardrail-scan/v1``)."""
    risk = scan.risk
    return {
        "schema": "guardrail-scan/v1",
        "scan_id": scan.scan_id,
        "source_name": scan.source_name,
        "status": scan.status.value,
        "created_at": scan.created_at.isoformat(),
        "policy_version": scan.policy_version,
        "file_count": scan.file_count,
        "resource_count": scan.resource_count,
        "unknown_count": scan.unknown_count,
        "errors": list(scan.errors),
        "risk": None
        if risk is None
        else {
            "score": risk.score,
            "grade": risk.grade,
            "weighted_total": risk.weighted_total,
            "k": risk.k,
            "method": risk.method,
            "gate": {
                "status": "pass" if risk.gate.passed else "fail",
                "reasons": list(risk.gate.reasons),
                "max_score": risk.gate.max_score,
                "fail_on_severity": risk.gate.fail_on_severity.name
                if risk.gate.fail_on_severity
                else None,
            },
            "severity_counts": {s.name: n for s, n in risk.severity_counts.items()},
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.name,
                "title": f.title,
                "resource": f.resource_address,
                "resource_type": f.resource_type,
                "provider": f.provider,
                "file": f.source_file,
                "line": f.source_line,
                "message": f.message,
                "rationale": f.rationale,
                "remediation": f.remediation,
                "fix_guidance": f.fix_guidance,
                "frameworks": [f"{m.framework} {m.control}" for m in f.frameworks],
                "evidence": dict(f.evidence),
            }
            for f in _ordered(list(scan.findings))
        ],
    }


def summary_panel(scan: Scan) -> Panel:
    risk = scan.risk
    lines = Text()
    lines.append(f"Source     {scan.source_name}\n")
    lines.append(f"Files      {scan.file_count}   Resources {scan.resource_count}\n")
    lines.append(f"Policy     {scan.policy_version}\n")
    if risk is None:
        lines.append(f"Status     {scan.status.value}", style="bold red")
        return Panel(lines, title="guardrail scan", border_style="red")
    lines.append("Risk score ")
    lines.append(f"{risk.score}/100", style=GRADE_STYLE.get(risk.grade, "bold"))
    lines.append("   Grade ")
    lines.append(risk.grade, style=GRADE_STYLE.get(risk.grade, "bold"))
    lines.append(f"   Findings {risk.finding_count}\n")
    counts = risk.severity_counts
    for sev in sorted(Severity, key=lambda s: -s.rank):
        lines.append(f"{sev.name.title()} {counts.get(sev, 0)}  ", style=SEVERITY_STYLE[sev])
    lines.append("\n")
    if risk.gate.passed:
        lines.append("Gate       PASSED", style="bold green")
    else:
        lines.append("Gate       FAILED", style="bold red")
        for reason in risk.gate.reasons:
            lines.append(f"\n  - {reason}")
    return Panel(lines, title="guardrail scan", border_style="green" if risk.gate.passed else "red")


def findings_table(scan: Scan) -> Table:
    table = Table(box=box.SIMPLE_HEAVY, expand=True, padding=(0, 1))
    table.add_column("Severity", no_wrap=True, min_width=8)
    table.add_column("Rule", no_wrap=True, min_width=11)
    table.add_column("Where", overflow="fold", ratio=2, min_width=18)
    table.add_column("Issue", overflow="fold", ratio=3, min_width=24)
    for f in _ordered(list(scan.findings)):
        where = Text(f.resource_address, style="bold")
        where.append(
            "\n" + f.source_file + (f":{f.source_line}" if f.source_line else ""), style="dim"
        )
        table.add_row(
            Text(f.severity.name, style=SEVERITY_STYLE[f.severity]),
            f.rule_id,
            where,
            Text(f.message),
        )
    return table


def remediation_block(scan: Scan) -> Group:
    parts: list[Any] = []
    seen: set[str] = set()
    for f in _ordered(list(scan.findings)):
        if f.rule_id in seen:
            continue
        seen.add(f.rule_id)
        body = Text()
        body.append(f"{f.title}\n", style="bold")
        body.append(f"Why: {f.rationale}\n")
        body.append(f"Recommended: {f.remediation}")
        if f.fix_guidance:
            body.append(f"\nSuggested fix (not applied): {f.fix_guidance}")
        parts.append(
            Panel(body, title=f"{f.rule_id} [{f.severity.name}]", border_style="dim", expand=True)
        )
    return Group(*parts)


def print_table(console: Console, scan: Scan, *, details: bool) -> None:
    console.print(summary_panel(scan))
    if scan.findings:
        console.print(findings_table(scan))
        if details:
            console.print(remediation_block(scan))
        else:
            console.print("[dim]Add --details for why each rule matters and how to fix it.[/dim]")
    elif scan.risk is not None:
        console.print("[green]No rule in the active baseline was violated.[/green]")
    for problem in scan.errors:
        console.print(Text.assemble(("warning: ", "yellow"), problem))
    console.print(Text(DISCLAIMER, style="dim"))
