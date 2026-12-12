"""REST API integration tests (FastAPI TestClient, real use cases, in-memory SQLite)."""

from __future__ import annotations

import json
import tempfile

import pytest

from .conftest import TEST_KEY, make_zip, sample

INSECURE_TF = ("insecure.tf", sample("terraform/insecure.tf"))
SECURE_TF = ("secure.tf", sample("terraform/secure.tf"))
INSECURE_CFN = ("insecure.yaml", sample("cloudformation/insecure.yaml"))


def assert_error(resp, status, code):
    assert resp.status_code == status, resp.text
    body = resp.json()
    assert set(body) == {"error"} and body["error"]["code"] == code
    assert body["error"]["message"]
    return body["error"]


# --- health ------------------------------------------------------------------------------


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {
        "status": "ok",
        "version": "0.1.0",
        "database": "ok",
        "auth_enabled": False,
    }


def test_health_reports_database_down(make_client):
    c = make_client(services={"database_ok": lambda: False})
    resp = c.get("/health")
    assert resp.status_code == 503 and resp.json()["database"] == "unavailable"


# --- upload and scan result ----------------------------------------------------------------


def test_upload_single_file_runs_and_stores_a_scan(client, upload):
    resp = upload(INSECURE_TF)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert resp.headers["location"] == f"/api/v1/scans/{body['id']}"
    assert body["status"] == "completed" and body["file_count"] == 1
    assert (body["risk_score"], body["grade"], body["gate_status"]) == (87, "F", "fail")
    assert body["finding_count"] == 12 and body["severity_counts"]["CRITICAL"] == 2
    assert body["risk"]["gate"]["reasons"] and body["triggered_by"] == "api"
    assert body["links"]["sarif"].endswith("/report.sarif")
    detail = client.get(body["links"]["self"]).json()
    assert detail["id"] == body["id"] and detail["risk"] == body["risk"]


def test_upload_multiple_files_and_formats(upload):
    body = upload(
        INSECURE_TF,
        SECURE_TF,
        INSECURE_CFN,
        ("template.json", b'{"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}'),
    ).json()
    assert body["file_count"] == 4 and body["finding_count"] == 24 + 2  # +S3-002/003 on B
    files = {f["file"] for f in body["risk"]["by_file"]}
    assert {"insecure.tf", "insecure.yaml", "template.json"} <= files


def test_clean_upload_scores_zero(upload):
    body = upload(SECURE_TF).json()
    assert (body["risk_score"], body["grade"], body["gate_status"]) == (0, "A", "pass")


def test_zip_upload_keeps_relative_paths(client, upload):
    archive = make_zip(
        {
            "infra/terraform/main.tf": sample("terraform/insecure.tf"),
            "infra/cfn/stack.yaml": sample("cloudformation/secure.yaml"),
            "infra/empty-dir/": b"",
        }
    )
    body = upload(("repo.zip", archive), client_name="cli").json()
    assert body["file_count"] == 2 and body["triggered_by"] == "cli"
    findings = client.get(f"/api/v1/scans/{body['id']}/findings").json()
    assert {f["file"] for f in findings["items"]} == {"infra/terraform/main.tf"}


def test_parser_errors_are_reported_safely_and_other_files_still_scanned(upload):
    resp = upload(("broken.tf", b'resource "aws_s3_bucket" "b" {\n  bucket = \n'), INSECURE_TF)
    assert resp.status_code == 201
    body = resp.json()
    assert body["finding_count"] == 12 and len(body["errors"]) == 1
    assert "broken.tf" in body["errors"][0]
    assert "auditor-scan-" not in resp.text and tempfile.gettempdir() not in resp.text


def test_secret_values_never_leave_the_api(client, upload):
    body = upload(INSECURE_TF).json()
    findings = client.get(f"/api/v1/scans/{body['id']}/findings").text
    sarif = client.get(f"/api/v1/scans/{body['id']}/report.sarif").text
    for text in (findings, sarif, json.dumps(body)):
        assert "FakePassword123!" not in text


# --- invalid uploads -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("files", "status", "code"),
    [
        ([("notes.txt", b"hello")], 415, "unsupported_file_type"),
        ([("script.py", b"print(1)")], 415, "unsupported_file_type"),
        ([("binary.tf", b"\x00\x01\x02")], 415, "unsupported_content"),
        ([("latin1.yaml", "caf\xe9: 1".encode("latin-1"))], 415, "unsupported_content"),
        ([("broken.zip", b"PK\x03\x04 not really")], 400, "invalid_archive"),
        ([("a.tf", b"x"), ("a.tf", b"y")], 400, "duplicate_file"),
        ([("we$ird.tf", b"x")], 400, "invalid_filename"),
    ],
)
def test_invalid_files_are_rejected(upload, files, status, code):
    assert_error(upload(*files), status, code)


def test_missing_files_field_is_a_validation_error(client):
    err = assert_error(
        client.post("/api/v1/scans", data={"source_name": "x"}), 422, "validation_error"
    )
    assert any(d["field"] and "files" in d["field"] for d in err["details"])


@pytest.mark.parametrize(
    "data", [{"source_name": "bad<name>"}, {"client": "email"}, {"source_name": "x" * 200}]
)
def test_form_fields_are_validated(client, data):
    resp = client.post("/api/v1/scans", files=[("files", ("a.tf", b"", "text/plain"))], data=data)
    assert_error(resp, 422, "validation_error")


def test_rejected_upload_stores_nothing(client, upload):
    upload(("notes.txt", b"x"))
    assert client.get("/api/v1/scans").json()["total"] == 0


# --- size limits ---------------------------------------------------------------------------


def test_oversized_upload_is_rejected_before_reading(upload):
    big = b"# padding\n" * (530 * 1024)  # ~5.2 MB
    assert_error(upload(("big.tf", big)), 413, "payload_too_large")


def test_oversized_upload_is_rejected_while_reading(make_client, upload):
    from auditor.api.uploads import UploadLimits

    c = make_client(config={"upload_limits": UploadLimits(max_total_bytes=10_000)})
    assert_error(upload(("big.tf", b"#" * 20_000), c=c), 413, "payload_too_large")


def test_zip_bomb_is_rejected(upload):
    bomb = make_zip({"bomb.tf": b"#" * (3 * 1024 * 1024)})
    assert len(bomb) < 100_000
    assert_error(upload(("bomb.zip", bomb)), 413, "archive_too_large")


def test_too_many_files(make_client, upload):
    from auditor.api.uploads import UploadLimits

    c = make_client(config={"upload_limits": UploadLimits(max_files=2)})
    archive = make_zip({f"f{i}.tf": b"# x\n" for i in range(3)})
    assert_error(upload(("many.zip", archive), c=c), 413, "too_many_files")


# --- zip safety ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "entry", ["../evil.tf", "a/../../evil.tf", "/etc/evil.tf", "C:/evil.tf", "..\\evil.tf"]
)
def test_zip_path_traversal_is_rejected(upload, entry):
    err = assert_error(upload(("t.zip", make_zip({entry: b"# x"}))), 400, "unsafe_archive")
    assert "auditor-scan-" not in err["message"]


def test_zip_symlink_is_rejected(upload):
    archive = make_zip({"ok.tf": b"# x"}, symlinks={"link.tf": "/etc/passwd"})
    assert_error(upload(("s.zip", archive)), 400, "unsafe_archive")


@pytest.mark.parametrize(
    ("entries", "code"),
    [
        ({"readme.md": b"# docs", "main.tf": b"# x"}, "unsupported_file_type"),
        ({"inner.zip": make_zip({"a.tf": b"# x"})}, "unsupported_file_type"),
    ],
)
def test_zip_with_unsupported_content_is_rejected(upload, entries, code):
    assert_error(upload(("u.zip", make_zip(entries))), 415, code)


def test_empty_zip_is_rejected(upload):
    assert_error(upload(("e.zip", make_zip({}))), 400, "no_files")


# --- temp-file cleanup ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "files",
    [
        [INSECURE_TF],
        [("t.zip", make_zip({"ok.tf": b"# x", "../evil.tf": b"# y"}))],
        [("ok.tf", b"# x"), ("bad.txt", b"x")],
    ],
)
def test_temporary_directories_are_always_removed(upload, monkeypatch, files):
    created = []
    real = tempfile.mkdtemp

    def spy(*a, **kw):
        path = real(*a, **kw)
        created.append(path)
        return path

    monkeypatch.setattr("auditor.api.uploads.tempfile.mkdtemp", spy)
    upload(*files)
    assert created, "staging should have used a temp dir"
    from pathlib import Path

    assert not any(Path(p).exists() for p in created)


# --- listing, filtering --------------------------------------------------------------------


@pytest.fixture
def scan_id(upload):
    return upload(INSECURE_TF, INSECURE_CFN).json()["id"]


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({}, 24),
        ({"severity": "CRITICAL"}, 4),
        ({"severity": ["CRITICAL", "MEDIUM"]}, 10),
        ({"min_severity": "HIGH"}, 18),
        ({"rule_id": "AWS-EC2-001"}, 2),
        ({"rule_id": ["AWS-EC2-001", "AWS-IAM-001"]}, 4),
        ({"file": "insecure.yaml"}, 12),
        ({"file": "insecure.yaml", "severity": "HIGH"}, 7),
        ({"resource_type": "aws_rds_instance"}, 6),
        ({"file": "nope.tf"}, 0),
    ],
)
def test_finding_filters(client, scan_id, params, expected):
    resp = client.get(f"/api/v1/scans/{scan_id}/findings", params=params)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total"] == expected and len(body["items"]) == expected


def test_findings_shape_and_pagination(client, scan_id):
    page = client.get(f"/api/v1/scans/{scan_id}/findings", params={"limit": 5, "offset": 5}).json()
    assert page["total"] == 24 and len(page["items"]) == 5 and page["offset"] == 5
    f = page["items"][0]
    for key in (
        "rule_id",
        "severity",
        "resource_address",
        "file",
        "line",
        "remediation",
        "rationale",
        "frameworks",
        "evidence",
    ):
        assert key in f
    ranks = [f["severity"] for f in client.get(f"/api/v1/scans/{scan_id}/findings").json()["items"]]
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    assert ranks == sorted(ranks, key=order.index)


@pytest.mark.parametrize(
    "params",
    [
        {"severity": "SEVERE"},
        {"limit": 0},
        {"limit": 5000},
        {"offset": -1},
        {"min_severity": "high"},
    ],
)
def test_invalid_filters_are_rejected(client, scan_id, params):
    assert_error(
        client.get(f"/api/v1/scans/{scan_id}/findings", params=params), 422, "validation_error"
    )


def test_unknown_scan_is_404(client):
    assert_error(client.get("/api/v1/scans/scan_missing"), 404, "scan_not_found")
    assert_error(client.get("/api/v1/scans/scan_missing/findings"), 404, "scan_not_found")
    assert_error(client.get("/api/v1/scans/scan_missing/report.sarif"), 404, "scan_not_found")


def test_invalid_scan_id_is_422(client):
    assert_error(client.get("/api/v1/scans/bad%20id%3B"), 422, "validation_error")


def test_list_scans_and_filters(client, upload):
    upload(INSECURE_TF, source_name="app-a")
    upload(SECURE_TF, source_name="app-b")
    body = client.get("/api/v1/scans").json()
    assert body["total"] == 2 and [s["source_name"] for s in body["items"]] == ["app-b", "app-a"]
    only_a = client.get("/api/v1/scans", params={"source_name": "app-a"}).json()
    assert [s["source_name"] for s in only_a["items"]] == ["app-a"]
    assert client.get("/api/v1/scans", params={"status": "failed"}).json()["total"] == 0
    assert (
        client.get("/api/v1/scans", params={"limit": 1}).json()["items"][0]["source_name"]
        == "app-b"
    )
    assert_error(client.get("/api/v1/scans", params={"status": "weird"}), 422, "validation_error")


# --- rules and trend -----------------------------------------------------------------------


def test_rules(client):
    body = client.get("/api/v1/rules").json()
    assert body["policy_name"] == "iac-security-baseline" and body["total"] == 12
    rule = next(r for r in body["rules"] if r["id"] == "AWS-EC2-001")
    assert rule["severity"] == "HIGH" and rule["parameters"]["ports"] == [22]
    assert rule["frameworks"] and rule["check"] == "sg_public_ingress"


def test_trend(client, upload):
    upload(INSECURE_TF, source_name="app")
    upload(SECURE_TF, source_name="app")
    upload(INSECURE_CFN, source_name="other")
    points = client.get("/api/v1/stats/trend").json()["points"]
    assert [p["risk_score"] for p in points] == [87, 0, 87]
    app = client.get("/api/v1/stats/trend", params={"source_name": "app"}).json()
    assert [p["gate_status"] for p in app["points"]] == ["fail", "pass"]
    assert (
        client.get("/api/v1/stats/trend", params={"limit": 1}).json()["points"][0]["source_name"]
        == "other"
    )


# --- SARIF ---------------------------------------------------------------------------------


def test_sarif_report(client, upload):
    scan = upload(INSECURE_TF).json()
    resp = client.get(f"/api/v1/scans/{scan['id']}/report.sarif")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/sarif+json")
    assert f"{scan['id']}.sarif" in resp.headers["content-disposition"]
    sarif = resp.json()
    assert sarif["version"] == "2.1.0" and "sarif-2.1.0" in sarif["$schema"]
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == sorted(r["id"] for r in rules) and len(rules) == 12
    assert len(run["results"]) == 12
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in {"error", "warning", "note"}
        loc = result["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "insecure.tf" and loc["region"]["startLine"] >= 1
    crit = next(r for r in rules if r["id"] == "AWS-IAM-001")
    assert crit["properties"]["security-severity"] == "9.5"
    assert run["properties"]["riskScore"] == 87


def test_sarif_scan_scoped_finding_has_logical_location_only(client, upload):
    scan = upload(("t.json", b'{"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}')).json()
    run = client.get(f"/api/v1/scans/{scan['id']}/report.sarif").json()["runs"][0]
    trail = next(r for r in run["results"] if r["ruleId"] == "AWS-CT-001")
    assert "physicalLocation" not in trail["locations"][0]
    assert trail["locations"][0]["logicalLocations"][0]["kind"] == "resource"


# --- auth, CORS, headers, errors, OpenAPI --------------------------------------------------


def test_api_key_auth(make_client, upload):
    c = make_client(config={"api_key": TEST_KEY})
    assert_error(c.get("/api/v1/scans"), 401, "unauthorized")
    assert_error(
        c.get("/api/v1/scans", headers={"X-API-Key": "wrong-key-0123456789"}), 401, "unauthorized"
    )
    assert c.get("/api/v1/scans", headers={"X-API-Key": TEST_KEY}).status_code == 200
    assert c.get("/health").status_code == 200 and c.get("/health").json()["auth_enabled"]
    resp = c.post("/api/v1/scans", headers={"X-API-Key": TEST_KEY}, files=[("files", INSECURE_TF)])
    assert resp.status_code == 201


def test_api_config_rejects_weak_settings():
    from auditor.api.dependencies import ApiConfig

    with pytest.raises(ValueError):
        ApiConfig(api_key="short")
    with pytest.raises(ValueError):
        ApiConfig(cors_origins=("*",))


def test_cors_allows_only_the_dashboard(client):
    ok = client.options(
        "/api/v1/scans",
        headers={"Origin": "http://localhost:8501", "Access-Control-Request-Method": "GET"},
    )
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:8501"
    bad = client.options(
        "/api/v1/scans",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in bad.headers


def test_security_headers(client):
    resp = client.get("/api/v1/rules")
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["cache-control"] == "no-store"


def test_unexpected_errors_are_generic(make_client, upload):
    class Boom:
        def execute(self, command):
            raise RuntimeError("internal secret detail /srv/path")

    c = make_client(services={"run_scan": Boom()})
    resp = upload(INSECURE_TF, c=c)
    err = assert_error(resp, 500, "internal_error")
    assert "secret" not in resp.text and "/srv" not in resp.text and err["details"] == []


def test_unknown_route_is_structured(client):
    assert_error(client.get("/api/v1/nope"), 404, "not_found")


def test_openapi_documents_endpoints_examples_and_auth(client):
    spec = client.get("/openapi.json").json()
    for path in (
        "/api/v1/scans",
        "/api/v1/scans/{scan_id}",
        "/api/v1/scans/{scan_id}/findings",
        "/api/v1/scans/{scan_id}/report.sarif",
        "/api/v1/rules",
        "/api/v1/stats/trend",
        "/health",
    ):
        assert path in spec["paths"], path
    assert spec["components"]["securitySchemes"]["APIKeyHeader"]["name"] == "X-API-Key"
    post = spec["paths"]["/api/v1/scans"]["post"]
    assert post["description"] and {"201", "413", "415"} <= set(post["responses"])
    assert "examples" in json.dumps(spec["components"]["schemas"]["ScanSummary"])
    assert "RBAC" in spec["info"]["description"]
