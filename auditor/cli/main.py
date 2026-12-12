"""``guardrail`` command line interface (Typer + Rich).

Entry point: ``auditor.bootstrap.cli_entry``.

* ``guardrail scan PATH`` runs the scan use case in-process (offline, nothing stored) and
  exits non-zero when the gate fails, for CI.
* ``guardrail push PATH`` uploads files to the REST API (``POST /api/v1/scans``) so results
  land in the shared history and dashboard; it never touches the database directly.

Exit codes: 0 gate passed / success, 1 gate failed, 2 invalid input or usage,
3 scan or API failure.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from auditor import __version__
from auditor.cli.api_client import DEFAULT_API_URL, ApiClientError, AuditorApiClient
from auditor.cli.render import print_table, scan_to_dict
from auditor.domain.errors import AuditorError
from auditor.domain.risk import GateConfig
from auditor.domain.scan import Scan
from auditor.domain.value_objects import ScanStatus, Severity
from auditor.ports.inbound import RunScanUseCase, ScanCommand
from auditor.ports.outbound.reporting import ReportExporter

EXIT_OK, EXIT_GATE_FAILED, EXIT_INPUT, EXIT_ERROR = 0, 1, 2, 3
LOCAL_EXTENSIONS = (".tf", ".yaml", ".yml", ".json")
SKIP_DIRS = {"node_modules", "__pycache__", "venv"}

GateOverride = Callable[[GateConfig], GateConfig]


@dataclass(frozen=True, slots=True)
class CliServices:
    """What the CLI needs from the composition root (``auditor.bootstrap.cli_entry``)."""

    local_scan: Callable[[GateOverride | None], RunScanUseCase]
    exporters: Callable[[], Mapping[str, ReportExporter]]


_services: CliServices | None = None


def configure(services: CliServices) -> None:
    global _services
    _services = services


def services() -> CliServices:
    if _services is None:  # pragma: no cover - wiring error
        raise RuntimeError("CLI is not configured; run it via auditor.bootstrap.cli_entry")
    return _services


app = typer.Typer(
    name="guardrail",
    help="Offline security guardrails for Terraform and CloudFormation.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)
out = Console()
err = Console(stderr=True)


class OutputFormat(StrEnum):
    table = "table"
    json = "json"
    sarif = "sarif"


class FailOn(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    NONE = "NONE"


def fail(message: str, hint: str = "", code: int = EXIT_INPUT) -> typer.Exit:
    err.print(Text.assemble(("error: ", "bold red"), message))
    if hint:
        err.print(Text.assemble(("hint:  ", "cyan"), hint))
    return typer.Exit(code)


def collect_local_files(path: Path) -> tuple[list[Path], Path]:
    """Supported files under ``path`` and the root used for reported paths (the current
    directory when ``path`` is inside it, so SARIF URIs match the repository layout)."""
    path = path.resolve()
    if path.is_file():
        if path.suffix.lower() not in LOCAL_EXTENSIONS:
            raise fail(
                f"'{path.name}' is not a supported file.",
                "Scan .tf, .yaml, .yml or .json files, or a directory containing them. "
                "Use `guardrail push` to send a .zip to the API.",
            )
        files = [path]
        base = path.parent
    elif path.is_dir():
        files = []
        for dirpath, dirnames, filenames in os.walk(path):
            dirnames[:] = sorted(
                d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS
            )
            for name in sorted(filenames):
                candidate = Path(dirpath) / name
                if candidate.suffix.lower() in LOCAL_EXTENSIONS and not candidate.is_symlink():
                    files.append(candidate)
        base = path
    else:
        raise fail(f"Path not found: {path}", "Check the path, or run from the repository root.")
    if not files:
        raise fail(
            f"No .tf, .yaml, .yml or .json files found under {path}.",
            "Point guardrail at your IaC directory (hidden folders such as .terraform are "
            "skipped).",
        )
    cwd = Path.cwd().resolve()
    root = cwd if cwd == base or cwd in base.parents else base
    return files, root


def gate_override(fail_on: FailOn | None, threshold: int | None) -> GateOverride | None:
    if fail_on is None and threshold is None:
        return None

    def _apply(gate: GateConfig) -> GateConfig:
        severity = gate.fail_on_severity
        if fail_on is not None:
            severity = None if fail_on is FailOn.NONE else Severity(fail_on.value.lower())
        return GateConfig(
            max_score=gate.max_score if threshold is None else threshold,
            fail_on_severity=severity,
        )

    return _apply


def emit(text: str, output: Path | None) -> None:
    if output is None:
        out.out(text, highlight=False)  # raw stdout, no Rich styling: machine-readable
    else:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + "\n", encoding="utf-8")
        err.print(f"Report written to [bold]{output}[/bold]")


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="IaC file or directory to scan.")],
    fmt: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.table,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on",
            case_sensitive=False,
            help="Fail the gate if any finding is at or above this severity "
            "(NONE disables). Default: rules/scoring.yaml.",
        ),
    ] = None,
    threshold: Annotated[
        int | None,
        typer.Option(
            "--threshold",
            min=0,
            max=100,
            help="Fail the gate if the risk score is above N. Default: rules/scoring.yaml.",
        ),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to a file.")
    ] = None,
    source_name: Annotated[
        str | None, typer.Option("--source-name", help="Name shown in reports.")
    ] = None,
    details: Annotated[
        bool, typer.Option("--details", help="Table format: show rationale and remediation.")
    ] = False,
) -> None:
    """Scan IaC locally (offline, nothing stored). Exits 1 when the gate fails."""
    files, root = collect_local_files(path)
    try:
        service = services().local_scan(gate_override(fail_on, threshold))
        result = service.execute(
            ScanCommand(
                source_name=source_name or path.resolve().name or "local",
                paths=files,
                root=root,
                triggered_by="cli",
                persist=False,
            )
        )
    except (AuditorError, ValueError) as exc:
        raise fail(
            f"Scan failed: {exc}", "Check rules/baseline.yaml and rules/scoring.yaml.", EXIT_ERROR
        ) from None
    render(result, fmt, output, details)
    raise typer.Exit(exit_code(result))


def render(result: Scan, fmt: OutputFormat, output: Path | None, details: bool) -> None:
    if fmt is OutputFormat.json:
        emit(json.dumps(scan_to_dict(result), indent=2), output)
    elif fmt is OutputFormat.sarif:
        emit(services().exporters()["sarif"].export(result).decode("utf-8"), output)
    else:
        if output is not None:
            emit(json.dumps(scan_to_dict(result), indent=2), output)
        print_table(out, result, details=details)
    if fmt is not OutputFormat.table and result.risk is not None:
        state = "passed" if result.risk.gate.passed else "FAILED"
        err.print(
            f"{result.risk.finding_count} finding(s), score {result.risk.score}/100, "
            f"grade {result.risk.grade}, gate {state}",
            highlight=False,
        )


def exit_code(result: Scan) -> int:
    if result.status is ScanStatus.FAILED or result.risk is None:
        return EXIT_ERROR
    return EXIT_OK if result.risk.gate.passed else EXIT_GATE_FAILED


@app.command()
def push(
    path: Annotated[Path, typer.Argument(help="IaC file, directory or .zip to upload.")],
    api_url: Annotated[
        str,
        typer.Option("--api-url", envvar="AUDITOR_API_BASE_URL", help="Auditor API base URL."),
    ] = DEFAULT_API_URL,
    api_key: Annotated[
        str | None,
        typer.Option(
            "--api-key",
            envvar="AUDITOR_API_KEY",
            help="API key if the server requires one (prefer the env var).",
            show_default=False,
        ),
    ] = None,
    source_name: Annotated[
        str | None, typer.Option("--source-name", help="Groups scans in history and trend.")
    ] = None,
    enforce_gate: Annotated[
        bool, typer.Option("--enforce-gate", help="Exit 1 when the server-side gate fails.")
    ] = False,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the API response as JSON.")
    ] = False,
) -> None:
    """Upload files to the auditor REST API; the scan is stored and shown in the dashboard."""
    if not path.exists():
        raise fail(f"Path not found: {path}")
    client = AuditorApiClient(base_url=api_url, api_key=api_key or None)
    try:
        with err.status("Uploading and scanning..."):
            result = client.push([path], source_name=source_name or path.resolve().name)
    except ApiClientError as exc:
        raise fail(exc.message, push_hint(exc, api_url), EXIT_ERROR) from None
    finally:
        client.close()
    if as_json:
        out.out(json.dumps(result, indent=2), highlight=False)
    else:
        gate = result.get("gate_status")
        style = "green" if gate == "pass" else "red"
        out.print(Text.assemble(("Scan id   ", "bold"), result["id"]))
        out.print(
            Text.assemble(
                ("Result    ", "bold"),
                f"{result['finding_count']} finding(s), score {result['risk_score']}/100, "
                f"grade {result['grade']}, ",
                (f"gate {gate}", style),
            )
        )
        out.print(
            Text.assemble(("Details   ", "bold"), f"{api_url.rstrip('/')}{result['links']['self']}")
        )
        for problem in result.get("errors") or []:
            err.print(Text.assemble(("warning: ", "yellow"), problem))
    if enforce_gate and result.get("gate_status") != "pass":
        raise typer.Exit(EXIT_GATE_FAILED)


def push_hint(exc: ApiClientError, api_url: str) -> str:
    if exc.status == 0:
        return (
            f"Is the API running at {api_url}? Start it with `.\\tasks.ps1 run-api` "
            "or pass --api-url."
        )
    if exc.status == 401:
        return "Set AUDITOR_API_KEY to the key configured on the server."
    if exc.status == 413:
        return "Upload is too large (5 MB by default). Push a smaller directory."
    if exc.status in (400, 415):
        return "Push .tf, .yaml, .yml or .json files, or a .zip of them."
    return ""


@app.command()
def version() -> None:
    """Show the guardrail version."""
    out.print(f"guardrail {__version__}")
