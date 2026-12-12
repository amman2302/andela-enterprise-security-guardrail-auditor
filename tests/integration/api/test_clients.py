"""The CLI push client and the dashboard client talk to the real API (in-process)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from auditor.cli.api_client import ApiClientError, AuditorApiClient, collect_files
from dashboard.api_client import DashboardApiClient, DashboardApiError

from .conftest import ROOT, SAMPLES, TEST_KEY


def test_cli_push_uploads_a_directory(client):
    api = AuditorApiClient(client=client)
    scan = api.push([SAMPLES / "terraform"], source_name="cli-app")
    assert scan["triggered_by"] == "cli" and scan["file_count"] == 2
    assert scan["finding_count"] == 12
    assert api.get_scan(scan["id"])["id"] == scan["id"]
    assert b'"version": "2.1.0"' in api.sarif(scan["id"])


def test_cli_collects_only_supported_files(tmp_path):
    (tmp_path / "a.tf").write_text("# x")
    (tmp_path / "notes.md").write_text("x")
    (tmp_path / ".terraform").mkdir()
    (tmp_path / ".terraform" / "cached.tf").write_text("# x")
    (tmp_path / "mod").mkdir()
    (tmp_path / "mod" / "b.yaml").write_text("x: 1")
    assert [f.upload_name for f in collect_files([tmp_path])] == ["a.tf", "mod__b.yaml"]


def test_cli_surfaces_structured_errors(make_client, tmp_path):
    c = make_client(config={"api_key": TEST_KEY})
    (tmp_path / "a.tf").write_text("# x")
    with pytest.raises(ApiClientError) as err:
        AuditorApiClient(client=c).push([tmp_path], "x")
    assert err.value.status == 401 and err.value.code == "unauthorized"
    ok = AuditorApiClient(api_key=TEST_KEY, client=c).push([tmp_path], "x")
    assert ok["status"] == "completed"
    with pytest.raises(ApiClientError, match="No .tf"):
        AuditorApiClient(client=c).push([tmp_path / "missing"], "x")


def test_dashboard_client_reads_everything_through_the_api(client):
    dash = DashboardApiClient(api_key="", client=client)
    scan = dash.upload(
        [("insecure.tf", (SAMPLES / "terraform/insecure.tf").read_bytes())], source_name="dash"
    )
    assert scan["triggered_by"] == "dashboard"
    assert dash.health()["status"] == "ok"
    assert dash.list_scans()["total"] == 1
    assert dash.get_scan(scan["id"])["grade"] == "F"
    assert dash.findings(scan["id"], severity=["CRITICAL"])["total"] == 2
    assert dash.rules()["total"] == 12
    assert [p["risk_score"] for p in dash.trend()["points"]] == [87]
    assert dash.sarif(scan["id"]).startswith(b"{")
    with pytest.raises(DashboardApiError) as err:
        dash.get_scan("scan_missing")
    assert err.value.status == 404 and err.value.code == "scan_not_found"


def test_dashboard_never_imports_the_auditor_package():
    for path in Path(ROOT / "dashboard").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = (
                [a.name for a in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
                if isinstance(node, ast.ImportFrom)
                else []
            )
            assert not any(n == "auditor" or n.startswith("auditor.") for n in names), path
