"""Pure helper logic for the dashboard (no Streamlit, no ``auditor`` imports): testable.

Everything here works on the JSON the REST API returns.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from dashboard.api_client import DashboardApiError

SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
# One palette everywhere (tiles, tables, charts). Colour-blind-safe-ish, readable on white.
SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#7F1D1D",
    "HIGH": "#DC2626",
    "MEDIUM": "#F59E0B",
    "LOW": "#2563EB",
    "INFO": "#6B7280",
}
# Text colour on each severity tile, chosen for contrast (amber needs dark text).
SEVERITY_TEXT: dict[str, str] = {
    "CRITICAL": "#FFFFFF",
    "HIGH": "#FFFFFF",
    "MEDIUM": "#1F2937",
    "LOW": "#FFFFFF",
    "INFO": "#FFFFFF",
}
SEVERITY_ICONS: dict[str, str] = {
    "CRITICAL": "🟥",
    "HIGH": "🔴",
    "MEDIUM": "🟠",
    "LOW": "🔵",
    "INFO": "⚪",
}
GRADE_COLORS: dict[str, str] = {
    "A": "#15803D",
    "B": "#65A30D",
    "C": "#CA8A04",
    "D": "#EA580C",
    "F": "#B91C1C",
}
# Gauge bands mirror the default grade bands in rules/scoring.yaml (A<=10 ... F<=100).
GAUGE_BANDS: tuple[tuple[int, int, str], ...] = (
    (0, 10, "#DCFCE7"),
    (10, 30, "#ECFCCB"),
    (30, 50, "#FEF9C3"),
    (50, 70, "#FFEDD5"),
    (70, 100, "#FEE2E2"),
)
ALLOWED_UPLOAD_TYPES: tuple[str, ...] = ("tf", "yaml", "yml", "json", "zip")
MAX_UPLOAD_BYTES = 5 * 1024 * 1024

RECOMMENDATION_NOTE = (
    "Recommendations only. The auditor does not change your files or infrastructure; "
    "review and apply any fix yourself, then rescan."
)
SCORE_NOTE = (
    "The risk score is a 0-100 prioritisation indicator, not a compliance percentage "
    "or proof of security."
)


_MD_SPECIAL = set("\\`*_{}[]()#+-.!|<>~$")


def md_escape(text: object) -> str:
    """Escape Markdown so API text (titles, messages, paths) renders literally, e.g. '*'."""
    return "".join("\\" + c if c in _MD_SPECIAL else c for c in str(text))


def severity_rank(severity: str) -> int:
    try:
        return SEVERITIES.index(severity)
    except ValueError:
        return len(SEVERITIES)


def severity_label(severity: str) -> str:
    return f"{SEVERITY_ICONS.get(severity, '')} {severity.title()}".strip()


def gate_label(status: str | None) -> str:
    if status == "pass":
        return "✅ Gate passed"
    if status == "fail":
        return "⛔ Gate failed"
    return "Gate n/a"


# --- upload ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UploadCheck:
    ok: bool
    errors: tuple[str, ...] = ()


def check_upload(
    files: Sequence[tuple[str, int]], source_name: str, max_bytes: int = MAX_UPLOAD_BYTES
) -> UploadCheck:
    """Client-side pre-check (the API validates again). ``files`` = (name, size)."""
    errors: list[str] = []
    if not files:
        errors.append("Choose at least one .tf, .yaml, .yml, .json or .zip file.")
    for name, _ in files:
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if ext not in ALLOWED_UPLOAD_TYPES:
            errors.append(f"'{name}' is not a supported file type.")
    total = sum(size for _, size in files)
    if total > max_bytes:
        errors.append(
            f"Total upload is {total / 1_048_576:.1f} MB; the limit is {max_bytes // 1_048_576} MB."
        )
    name = source_name.strip()
    if not name:
        errors.append("Enter a source name (for example the repository or app).")
    elif len(name) > 128 or not all(c.isalnum() or c in "._/ -" for c in name):
        errors.append("Source name may use letters, digits, spaces and . _ / - (max 128).")
    return UploadCheck(not errors, tuple(errors))


def describe_error(err: DashboardApiError) -> tuple[str, str]:
    """(kind, message) where kind is 'down' | 'validation' | 'auth' | 'not_found' | 'error'."""
    if err.status == 0:
        return "down", (
            "The auditor API is not reachable. Start it with `.\\tasks.ps1 run-api` "
            "and check AUDITOR_API_BASE_URL."
        )
    if err.status in (400, 413, 415, 422):
        return "validation", err.message
    if err.status == 401:
        return "auth", "The API rejected the request: set a valid AUDITOR_API_KEY."
    if err.status == 404:
        return "not_found", err.message
    return "error", f"The API returned an error ({err.status}): {err.message}"


# --- overview / analysis -----------------------------------------------------------------------


def severity_tiles(scan: Mapping[str, Any]) -> list[tuple[str, int, str]]:
    counts = scan.get("severity_counts") or {}
    return [(s, int(counts.get(s, 0)), SEVERITY_COLORS[s]) for s in SEVERITIES]


def severity_breakdown(scan: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [{"severity": s, "count": n, "color": c} for s, n, c in severity_tiles(scan)]


def top_rules(scan: Mapping[str, Any], limit: int = 10) -> list[dict[str, Any]]:
    rules = list((scan.get("risk") or {}).get("by_rule") or [])
    rules.sort(key=lambda r: (-float(r["weighted"]), -int(r["count"]), r["rule_id"]))
    return [
        {
            "rule_id": r["rule_id"],
            "severity": r["severity"],
            "count": int(r["count"]),
            "weighted": float(r["weighted"]),
            "color": SEVERITY_COLORS.get(r["severity"], "#999"),
        }
        for r in rules[:limit]
    ]


def risk_by_file(scan: Mapping[str, Any], limit: int = 15) -> list[dict[str, Any]]:
    files = list((scan.get("risk") or {}).get("by_file") or [])
    files.sort(key=lambda f: (-float(f["weighted"]), f["file"]))
    return [
        {"file": f["file"], "count": int(f["count"]), "weighted": float(f["weighted"])}
        for f in files[:limit]
    ]


def filter_options(scan: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """(rule ids, files) present in a scan, for the findings filters."""
    risk = scan.get("risk") or {}
    rules = sorted({r["rule_id"] for r in risk.get("by_rule") or []})
    files = sorted({f["file"] for f in risk.get("by_file") or []})
    return rules, files


# --- findings ----------------------------------------------------------------------------------


def finding_rows(findings: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Flat, display-ready rows, most severe first."""
    rows = [
        {
            "Severity": f["severity"],
            "Rule": f["rule_id"],
            "Title": f["title"],
            "Resource": f["resource_address"],
            "File": f["file"],
            "Line": f.get("line"),
            "Frameworks": ", ".join(
                f"{m['framework']} {m['control']}" for m in f.get("frameworks") or []
            ),
        }
        for f in findings
    ]
    rows.sort(key=lambda r: (severity_rank(r["Severity"]), r["Rule"], r["File"], r["Line"] or 0))
    return rows


def finding_heading(f: Mapping[str, Any]) -> str:
    where = f["file"] + (f":{f['line']}" if f.get("line") else "")
    return f"{severity_label(f['severity'])} · {f['rule_id']} · {f['resource_address']} ({where})"


# --- trend -------------------------------------------------------------------------------------


def trend_rows(trend: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "scan_id": p["scan_id"],
            "created_at": p["created_at"],
            "source": p["source_name"],
            "score": int(p["risk_score"]),
            "grade": p["grade"],
            "gate": p["gate_status"],
            "findings": int(p["finding_count"]),
        }
        for p in trend.get("points") or []
    ]


def scan_option_label(scan: Mapping[str, Any]) -> str:
    when = str(scan.get("created_at", ""))[:16].replace("T", " ")
    score = scan.get("risk_score")
    score_txt = f"{score}/{scan.get('grade')}" if score is not None else scan.get("status", "")
    return f"{scan.get('source_name')} · {when} UTC · {score_txt}"
