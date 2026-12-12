"""Dashboard helper logic and API-client mapping (no Streamlit runtime needed)."""

from __future__ import annotations

import httpx
import pytest

from dashboard import charts
from dashboard.api_client import DashboardApiClient, DashboardApiError
from dashboard.helpers import (
    RECOMMENDATION_NOTE,
    SEVERITIES,
    SEVERITY_COLORS,
    check_upload,
    describe_error,
    filter_options,
    finding_heading,
    finding_rows,
    gate_label,
    risk_by_file,
    scan_option_label,
    severity_breakdown,
    severity_tiles,
    top_rules,
    trend_rows,
)

SCAN = {
    "id": "scan_1",
    "source_name": "app",
    "created_at": "2026-12-12T10:30:00Z",
    "status": "completed",
    "risk_score": 87,
    "grade": "F",
    "severity_counts": {"CRITICAL": 2, "HIGH": 7, "MEDIUM": 3, "LOW": 0, "INFO": 0},
    "risk": {
        "by_rule": [
            {"rule_id": "AWS-S3-002", "severity": "MEDIUM", "count": 1, "weighted": 4.0},
            {"rule_id": "AWS-IAM-001", "severity": "CRITICAL", "count": 1, "weighted": 10.0},
            {"rule_id": "AWS-EC2-001", "severity": "HIGH", "count": 2, "weighted": 14.0},
        ],
        "by_file": [
            {"file": "b.tf", "count": 1, "weighted": 4.0},
            {"file": "a.tf", "count": 3, "weighted": 24.0},
        ],
    },
}
FINDING = {
    "severity": "HIGH",
    "rule_id": "AWS-EC2-001",
    "title": "SSH open",
    "file": "main.tf",
    "line": 12,
    "resource_address": "aws_security_group.web",
    "frameworks": [{"framework": "CIS AWS", "control": "5.2"}],
}


def test_one_colour_per_severity():
    assert list(SEVERITY_COLORS) == list(SEVERITIES)
    assert len(set(SEVERITY_COLORS.values())) == len(SEVERITIES)


def test_severity_tiles_fill_missing_counts():
    tiles = severity_tiles({"severity_counts": {"HIGH": 3}})
    assert [(s, n) for s, n, _ in tiles] == [
        ("CRITICAL", 0),
        ("HIGH", 3),
        ("MEDIUM", 0),
        ("LOW", 0),
        ("INFO", 0),
    ]
    assert severity_breakdown(SCAN)[0] == {
        "severity": "CRITICAL",
        "count": 2,
        "color": SEVERITY_COLORS["CRITICAL"],
    }


def test_top_rules_and_files_sorted_by_weight():
    assert [r["rule_id"] for r in top_rules(SCAN)] == ["AWS-EC2-001", "AWS-IAM-001", "AWS-S3-002"]
    assert [r["rule_id"] for r in top_rules(SCAN, limit=1)] == ["AWS-EC2-001"]
    assert [f["file"] for f in risk_by_file(SCAN)] == ["a.tf", "b.tf"]
    assert filter_options(SCAN) == (["AWS-EC2-001", "AWS-IAM-001", "AWS-S3-002"], ["a.tf", "b.tf"])
    assert top_rules({"risk": None}) == [] and risk_by_file({}) == []


def test_finding_rows_order_and_shape():
    low = {**FINDING, "severity": "LOW", "rule_id": "AWS-X", "line": None, "frameworks": []}
    crit = {**FINDING, "severity": "CRITICAL", "rule_id": "AWS-IAM-001"}
    rows = finding_rows([low, FINDING, crit])
    assert [r["Severity"] for r in rows] == ["CRITICAL", "HIGH", "LOW"]
    assert rows[1]["Frameworks"] == "CIS AWS 5.2" and rows[2]["Line"] is None
    assert finding_heading(FINDING).endswith("aws_security_group.web (main.tf:12)")


@pytest.mark.parametrize(
    ("files", "source", "ok", "fragment"),
    [
        ([("main.tf", 100)], "app", True, None),
        ([("a.yaml", 1), ("b.zip", 1), ("c.JSON", 1)], "repo/x", True, None),
        ([], "app", False, "at least one"),
        ([("notes.txt", 10)], "app", False, "not a supported"),
        ([("big.tf", 6 * 1024 * 1024)], "app", False, "limit is 5 MB"),
        ([("a.tf", 1)], "  ", False, "source name"),
        ([("a.tf", 1)], "bad<name>", False, "Source name may"),
    ],
)
def test_check_upload(files, source, ok, fragment):
    result = check_upload(files, source)
    assert result.ok is ok
    if fragment:
        assert any(fragment in e for e in result.errors)


@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (0, "down"),
        (413, "validation"),
        (415, "validation"),
        (422, "validation"),
        (401, "auth"),
        (404, "not_found"),
        (500, "error"),
    ],
)
def test_describe_error(status, kind):
    assert describe_error(DashboardApiError(status, "x", "msg"))[0] == kind


def test_labels():
    assert gate_label("pass").endswith("passed") and gate_label("fail").endswith("failed")
    assert gate_label(None) == "Gate n/a"
    assert scan_option_label(SCAN) == "app · 2026-12-12 10:30 UTC · 87/F"
    assert "does not change" in RECOMMENDATION_NOTE


def test_trend_rows():
    rows = trend_rows(
        {
            "points": [
                {
                    "scan_id": "s",
                    "created_at": "t",
                    "source_name": "a",
                    "risk_score": 87,
                    "grade": "F",
                    "gate_status": "fail",
                    "finding_count": 12,
                    "severity_counts": {},
                }
            ]
        }
    )
    assert rows == [
        {
            "scan_id": "s",
            "created_at": "t",
            "source": "a",
            "score": 87,
            "grade": "F",
            "gate": "fail",
            "findings": 12,
        }
    ]
    assert trend_rows({}) == []


def test_charts_build():
    assert charts.risk_gauge(87, "F").data[0].value == 87
    assert list(charts.severity_bar(severity_breakdown(SCAN)).data[0].y) == [2, 7, 3, 0, 0]
    assert list(charts.top_rules_bar(top_rules(SCAN)).data[0].y)[-1] == "AWS-EC2-001"
    assert len(charts.file_risk_bar(risk_by_file(SCAN)).data[0].x) == 2
    trend = trend_rows(
        {
            "points": [
                {
                    "scan_id": "1",
                    "created_at": "t1",
                    "source_name": "a",
                    "risk_score": 87,
                    "grade": "F",
                    "gate_status": "fail",
                    "finding_count": 12,
                },
                {
                    "scan_id": "2",
                    "created_at": "t2",
                    "source_name": "b",
                    "risk_score": 0,
                    "grade": "A",
                    "gate_status": "pass",
                    "finding_count": 0,
                },
            ]
        }
    )
    assert [t.name for t in charts.trend_line(trend).data] == ["a", "b"]


# --- API client mapping (mock transport; no server) ------------------------------------------


def _client(handler) -> DashboardApiClient:
    http = httpx.Client(base_url="http://api.test", transport=httpx.MockTransport(handler))
    return DashboardApiClient(api_key="k" * 20, client=http)


def test_client_sends_key_and_drops_empty_filters():
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"items": [], "total": 0})

    _client(handler).findings("scan_1", severity=["HIGH", "LOW"], rule_id=None, file="")
    req = seen[0]
    assert req.headers["X-API-Key"] == "k" * 20
    assert req.url.path == "/api/v1/scans/scan_1/findings"
    assert req.url.params.get_list("severity") == ["HIGH", "LOW"]
    assert "rule_id" not in req.url.params and "file" not in req.url.params


def test_client_maps_structured_errors():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            415,
            json={
                "error": {"code": "unsupported_file_type", "message": "'x.txt' is not supported."}
            },
        )

    with pytest.raises(DashboardApiError) as err:
        _client(handler).upload([("x.txt", b"x")], "app")
    assert (err.value.status, err.value.code) == (415, "unsupported_file_type")


def test_client_maps_non_json_errors_and_connection_failures():
    with pytest.raises(DashboardApiError) as err:
        _client(lambda r: httpx.Response(502, text="bad gateway")).rules()
    assert (err.value.status, err.value.code) == (502, "http_error")

    def down(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with pytest.raises(DashboardApiError) as err:
        _client(down).list_scans()
    assert err.value.status == 0
    assert _client(down).health()["status"] == "unreachable"


def test_client_reads_environment(monkeypatch):
    monkeypatch.setenv("AUDITOR_API_BASE_URL", "http://example.internal:9000")
    monkeypatch.setenv("AUDITOR_API_KEY", "env-key-0123456789")
    c = DashboardApiClient()
    assert c.base_url.startswith("http://example.internal:9000")
    assert c._client.headers["X-API-Key"] == "env-key-0123456789"


def test_md_escape_renders_api_text_literally():
    from dashboard.helpers import md_escape

    assert md_escape("Action '*' on Resource '*'") == "Action '\\*' on Resource '\\*'"
    assert md_escape("[click](http://x)") == "\\[click\\]\\(http://x\\)"
    assert md_escape("main_db.tf") == "main\\_db\\.tf"


def test_tile_text_contrast():
    from dashboard.helpers import SEVERITY_TEXT

    assert set(SEVERITY_TEXT) == set(SEVERITIES) and SEVERITY_TEXT["MEDIUM"] != "#FFFFFF"


def test_file_chart_height_scales():
    one = charts.file_risk_bar([{"file": "a", "count": 1, "weighted": 1.0}])
    many = charts.file_risk_bar([{"file": str(i), "count": 1, "weighted": 1.0} for i in range(10)])
    assert one.layout.height < many.layout.height
