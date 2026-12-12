"""guardrail CLI: local scan (in-process) and push (through the REST API)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from auditor.bootstrap.cli_entry import app as guardrail_app
from auditor.cli import main as cli
from auditor.cli.api_client import AuditorApiClient

ROOT = Path(__file__).resolve().parents[3]
SAMPLES = ROOT / "samples"
runner = CliRunner()


def run(*args: str):
    return runner.invoke(guardrail_app, list(args))


@pytest.fixture(autouse=True)
def _cwd(monkeypatch):
    monkeypatch.chdir(ROOT)
    monkeypatch.setenv("COLUMNS", "160")


# --- scan: exit codes and gate -----------------------------------------------------------------


def test_insecure_sample_fails_the_gate():
    result = run("scan", "samples/terraform/insecure.tf")
    assert result.exit_code == cli.EXIT_GATE_FAILED, result.output
    assert "Gate       FAILED" in result.output and "87/100" in result.output
    assert "AWS-IAM-001" in result.output and "samples/terraform/insecure.tf:84" in result.output
    assert "FakePassword123!" not in result.output


def test_secure_sample_passes():
    result = run("scan", "samples/terraform/secure.tf")
    assert result.exit_code == cli.EXIT_OK, result.output
    assert "PASSED" in result.output and "No rule in the active baseline" in result.output
    assert "nothing was changed" in result.output


def test_directory_scan_skips_hidden_dirs(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "main.tf").write_text((SAMPLES / "terraform/secure.tf").read_text("utf-8"))
    hidden = tmp_path / ".terraform"
    hidden.mkdir()
    (hidden / "bad.tf").write_text((SAMPLES / "terraform/insecure.tf").read_text("utf-8"))
    result = run("scan", ".", "-f", "json")
    assert result.exit_code == 0
    doc = json.loads(result.stdout)
    assert doc["file_count"] == 1 and doc["findings"] == []


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (["--fail-on", "NONE", "--threshold", "100"], 0),
        (["--fail-on", "none", "--threshold", "100"], 0),
        (["--fail-on", "NONE"], 1),  # score 87 still above default 50
        (["--threshold", "90", "--fail-on", "NONE"], 0),
        (["--threshold", "90"], 1),  # CRITICAL findings still fail
        (["--fail-on", "LOW", "--threshold", "100"], 1),
    ],
)
def test_gate_overrides(args, code):
    result = run("scan", "samples/terraform/insecure.tf", "-f", "json", *args)
    assert result.exit_code == code, result.output
    gate = json.loads(result.stdout)["risk"]["gate"]
    assert gate["status"] == ("pass" if code == 0 else "fail")


def test_fail_on_high_fails_on_high_only_findings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "sg.tf").write_text(
        'resource "aws_security_group" "s" {\n  ingress {\n    from_port = 22\n'
        '    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    )
    assert run("scan", "sg.tf", "--threshold", "100").exit_code == 0  # default: CRITICAL only
    assert run("scan", "sg.tf", "--threshold", "100", "--fail-on", "HIGH").exit_code == 1


# --- scan: formats -------------------------------------------------------------------------------


def test_json_output_is_machine_readable():
    result = run("scan", "samples", "--format", "json")
    doc = json.loads(result.stdout)  # stdout holds only JSON; the summary goes to stderr
    assert (
        doc["schema"] == "guardrail-scan/v1" and doc["risk"]["score"] == 100
    )  # 36 findings saturate the curve
    assert doc["findings"][0]["severity"] == "CRITICAL"
    assert {"rule_id", "file", "line", "remediation", "frameworks"} <= set(doc["findings"][0])


def test_sarif_output_to_stdout_and_file(tmp_path):
    result = run(
        "scan", "samples/cloudformation", "-f", "sarif", "--fail-on", "NONE", "--threshold", "100"
    )
    assert json.loads(result.stdout)["version"] == "2.1.0"
    target = tmp_path / "out" / "guardrail.sarif"
    result = run("scan", "samples/terraform/insecure.tf", "-f", "sarif", "-o", str(target))
    assert result.exit_code == 1 and json.loads(target.read_text("utf-8"))["runs"]
    assert "Report written" in result.stderr


def test_details_shows_remediation_but_never_claims_a_fix():
    out = run("scan", "samples/terraform/insecure.tf", "--details").output
    assert "Recommended:" in out and "Suggested fix (not applied)" in out
    assert "fixed" not in out.lower().replace("not applied", "")


def test_parse_errors_are_warnings_not_crashes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "broken.tf").write_text('resource "x" "y" {\n  a = \n')
    (tmp_path / "ok.tf").write_text('resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n')
    result = run("scan", ".")
    assert result.exit_code == 0 and "warning:" in result.output and "broken.tf" in result.output


# --- scan: actionable errors ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "fragment"),
    [
        ("does-not-exist", "Path not found"),
        ("README.md", "not a supported file"),
        ("docs/diagrams", "No .tf, .yaml, .yml or .json files"),
    ],
)
def test_input_errors_exit_2_with_hint(path, fragment):
    result = run("scan", path)
    assert result.exit_code == cli.EXIT_INPUT
    assert fragment in result.output and "hint:" in result.output


def test_invalid_options_are_usage_errors():
    assert run("scan", "samples", "--threshold", "101").exit_code == 2
    assert run("scan", "samples", "--fail-on", "SEVERE").exit_code == 2
    assert run("scan", "samples", "--format", "xml").exit_code == 2


def test_policy_errors_exit_3(monkeypatch):
    def boom(_gate):
        raise ValueError("weights missing for severities: INFO")

    monkeypatch.setattr(cli, "_services", cli.CliServices(local_scan=boom, exporters=dict))
    result = run("scan", "samples/terraform/secure.tf")
    assert result.exit_code == cli.EXIT_ERROR and "Scan failed" in result.output


def test_version():
    assert run("version").output.startswith("guardrail 0.1.0")


# --- push: always through the REST API -----------------------------------------------------------


@pytest.fixture
def api_client(monkeypatch):
    """Route `guardrail push` to an in-process API (FastAPI TestClient over in-memory SQLite)."""
    from fastapi.testclient import TestClient

    from auditor.adapters.persistence import create_db_engine, init_schema
    from auditor.bootstrap.asgi import create_app
    from auditor.bootstrap.settings import Settings

    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    init_schema(engine)
    test_client = TestClient(create_app(Settings(_env_file=None, AUDITOR_API_KEY=None), engine))
    calls: list[dict] = []

    def factory(base_url, api_key=None, **_):
        calls.append({"base_url": base_url, "api_key": api_key})
        return AuditorApiClient(api_key=api_key, client=test_client)

    monkeypatch.setattr(cli, "AuditorApiClient", factory)
    yield test_client, calls
    engine.dispose()


def test_push_uploads_through_the_api_and_prints_the_scan_id(api_client):
    client, calls = api_client
    result = run(
        "push",
        "samples/terraform",
        "--source-name",
        "ci-app",
        "--api-url",
        "http://api.example:8000",
    )
    assert result.exit_code == 0, result.output
    assert calls == [{"base_url": "http://api.example:8000", "api_key": None}]
    scan_id = result.output.split("Scan id")[1].split()[0]
    stored = client.get(f"/api/v1/scans/{scan_id}").json()
    assert stored["source_name"] == "ci-app" and stored["triggered_by"] == "cli"
    assert "12 finding(s), score 87/100, grade F" in result.output
    assert f"http://api.example:8000/api/v1/scans/{scan_id}" in result.output


def test_push_json_and_enforce_gate(api_client):
    result = run("push", "samples/terraform/insecure.tf", "--json", "--enforce-gate")
    assert result.exit_code == cli.EXIT_GATE_FAILED
    assert json.loads(result.stdout)["gate_status"] == "fail"
    ok = run("push", "samples/terraform/secure.tf", "--enforce-gate")
    assert ok.exit_code == 0 and "gate pass" in ok.output


def test_push_reads_key_from_env(api_client, monkeypatch):
    _, calls = api_client
    monkeypatch.setenv("AUDITOR_API_KEY", "env-key-0123456789")
    monkeypatch.setenv("AUDITOR_API_BASE_URL", "http://from-env:8000")
    run("push", "samples/terraform/secure.tf")
    assert calls[-1] == {"base_url": "http://from-env:8000", "api_key": "env-key-0123456789"}


def test_push_api_errors_are_actionable(monkeypatch, tmp_path):
    from auditor.cli.api_client import ApiClientError

    class Failing:
        def __init__(self, status, code, message):
            self.exc = ApiClientError(status, code, message)

        def push(self, *a, **k):
            raise self.exc

        def close(self):
            pass

    cases = [
        (0, "connection_error", "Could not reach the API", "run-api"),
        (401, "unauthorized", "A valid X-API-Key header is required.", "AUDITOR_API_KEY"),
        (413, "payload_too_large", "Upload exceeds 5 MB.", "smaller"),
    ]
    for status, code, message, hint in cases:
        monkeypatch.setattr(
            cli, "AuditorApiClient", lambda *a, s=status, c=code, m=message, **k: Failing(s, c, m)
        )
        result = run("push", "samples/terraform/secure.tf")
        assert result.exit_code == cli.EXIT_ERROR
        assert message in result.output and hint in result.output
    assert run("push", "missing-dir").exit_code == cli.EXIT_INPUT


def test_cli_push_and_dashboard_do_not_import_persistence():
    import ast

    for path in [ROOT / "auditor/cli/api_client.py", *(ROOT / "dashboard").rglob("*.py")]:
        tree = ast.parse(path.read_text("utf-8"))
        mods = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        mods += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        assert not any("persistence" in m or "sqlalchemy" in m or "sqlite" in m for m in mods)
