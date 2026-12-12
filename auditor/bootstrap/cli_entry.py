"""Console-script entry point for ``guardrail``: wires the CLI to the use cases.

``pyproject.toml``: ``guardrail = "auditor.bootstrap.cli_entry:app"``.
"""

from __future__ import annotations

import typer

from auditor.bootstrap.cli_wiring import build_exporters, build_local_scan_service
from auditor.cli import main as cli


def build_app() -> typer.Typer:
    cli.configure(
        cli.CliServices(
            local_scan=lambda gate: build_local_scan_service(gate_override=gate),
            exporters=build_exporters,
        )
    )
    return cli.app


app = build_app()

if __name__ == "__main__":  # pragma: no cover
    app()
