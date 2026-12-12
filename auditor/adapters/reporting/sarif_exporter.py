"""SARIF 2.1.0 exporter so findings can surface in code-scanning tools (e.g. GitHub).

Only data already on the findings is exported: no secret values (evidence is safe metadata by
construction). Scan-scoped findings (e.g. "no CloudTrail declared") have no file location and
are reported with a logical location instead.
"""

from __future__ import annotations

import json
from typing import Any

from auditor.domain.finding import Finding
from auditor.domain.scan import Scan
from auditor.domain.value_objects import Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "iac-security-auditor"

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub code scanning reads properties.security-severity (CVSS-like 0.0-10.0).
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


class SarifExporter:
    """``ReportExporter`` for ``sarif``."""

    def __init__(self, tool_version: str = "0.1.0") -> None:
        self._tool_version = tool_version

    @property
    def format_name(self) -> str:
        return "sarif"

    @property
    def media_type(self) -> str:
        return "application/sarif+json"

    def export(self, scan: Scan) -> bytes:
        return json.dumps(self.to_dict(scan), indent=2, sort_keys=False).encode("utf-8")

    def to_dict(self, scan: Scan) -> dict[str, Any]:
        rule_ids = sorted({f.rule_id for f in scan.findings})
        first = {rid: next(f for f in scan.findings if f.rule_id == rid) for rid in rule_ids}
        rules = [self._rule(first[rid]) for rid in rule_ids]
        index = {rid: i for i, rid in enumerate(rule_ids)}
        run: dict[str, Any] = {
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": self._tool_version,
                    "semanticVersion": self._tool_version,
                    "rules": rules,
                }
            },
            "automationDetails": {"id": f"{TOOL_NAME}/{scan.scan_id}"},
            "columnKind": "unicodeCodePoints",
            "results": [self._result(f, index[f.rule_id]) for f in scan.findings],
            "properties": {
                "scanId": scan.scan_id,
                "sourceName": scan.source_name,
                "policyVersion": scan.policy_version,
                "riskScore": scan.risk.score if scan.risk else None,
                "grade": scan.risk.grade if scan.risk else None,
                "gate": ("pass" if scan.risk.gate.passed else "fail") if scan.risk else None,
            },
        }
        if scan.errors:
            run["invocations"] = [
                {
                    "executionSuccessful": True,
                    "toolExecutionNotifications": [
                        {"level": "warning", "message": {"text": e}} for e in scan.errors
                    ],
                }
            ]
        return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}

    @staticmethod
    def _rule(f: Finding) -> dict[str, Any]:
        help_text = f.remediation + (f"\n\nGuidance: {f.fix_guidance}" if f.fix_guidance else "")
        return {
            "id": f.rule_id,
            "name": f.rule_id.replace("-", ""),
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.rationale},
            "help": {"text": help_text},
            "defaultConfiguration": {"level": _LEVEL[f.severity]},
            "properties": {
                "security-severity": _SECURITY_SEVERITY[f.severity],
                "severity": f.severity.name,
                "ruleVersion": f.rule_version,
                "tags": ["security", "iac", *[str(m) for m in f.frameworks]],
            },
        }

    @staticmethod
    def _result(f: Finding, rule_index: int) -> dict[str, Any]:
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_index,
            "level": _LEVEL[f.severity],
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "partialFingerprints": {"auditorFindingKey/v1": f"{f.rule_id}:{f.resource_address}"},
            "properties": {
                "severity": f.severity.name,
                "resource": f.resource_address,
                "provider": f.provider,
                "evidence": dict(f.evidence),
            },
        }
        if f.is_scan_scoped:
            result["locations"] = [
                {"logicalLocations": [{"name": f.resource_address, "kind": "resource"}]}
            ]
        else:
            physical: dict[str, Any] = {"artifactLocation": {"uri": f.source_file}}
            if f.source_line:
                physical["region"] = {"startLine": f.source_line}
            result["locations"] = [
                {
                    "physicalLocation": physical,
                    "logicalLocations": [{"name": f.resource_address, "kind": "resource"}],
                }
            ]
        return result
