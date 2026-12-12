"""Render every dashboard section with Streamlit AppTest against the real API in-process.

The dashboard's HTTP client is pointed at a FastAPI TestClient (in-memory SQLite), so these
tests exercise the same REST calls as production without a server.
"""

from __future__ import annotations

from pathlib import Path

import pytest

st = pytest.importorskip("streamlit")
AppTest = pytest.importorskip("streamlit.testing.v1").AppTest

from fastapi.testclient import TestClient  # noqa: E402

from auditor.adapters.persistence import create_db_engine, init_schema  # noqa: E402
from auditor.bootstrap.asgi import create_app  # noqa: E402
from auditor.bootstrap.settings import Settings  # noqa: E402
from dashboard import api_client as dash_api  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
APP = ROOT / "dashboard" / "app.py"


@pytest.fixture
def api(monkeypatch):
    engine = create_db_engine("sqlite+pysqlite:///:memory:")
    init_schema(engine)
    client = TestClient(create_app(Settings(_env_file=None, AUDITOR_API_KEY=None), engine))
    original = dash_api.DashboardApiClient.__init__

    def init(self, base_url=None, api_key=None, timeout=30.0, client_=None, **kw):
        original(self, api_key="", client=client)

    monkeypatch.setattr(dash_api.DashboardApiClient, "__init__", init)
    st.cache_resource.clear()
    st.cache_data.clear()
    yield client
    st.cache_resource.clear()
    st.cache_data.clear()
    engine.dispose()


def upload(client, name, source="demo"):
    data = (ROOT / "samples" / "terraform" / name).read_bytes()
    return client.post(
        "/api/v1/scans", files=[("files", (name, data, "text/plain"))], data={"source_name": source}
    ).json()


def run_app():
    at = AppTest.from_file(str(APP), default_timeout=60).run()
    assert not at.exception, at.exception
    return at


def text_of(at) -> str:
    parts = [m.value for m in at.markdown] + [c.value for c in at.caption]
    parts += [e.value for e in (*at.info, *at.success, *at.warning, *at.error)]
    parts += [str(m.value) for m in at.metric] + [h.value for h in at.subheader]
    return "\n".join(parts)


def test_empty_state(api):
    at = run_app()
    assert "No scans yet" in text_of(at)
    assert [t.label for t in at.tabs][:2] == ["⬆️ Upload & Scan", "🎯 Risk Overview"]


def test_insecure_scan_renders_every_section(api):
    scan = upload(api, "insecure.tf")
    at = run_app()
    body = text_of(at)
    assert "Risk Overview · demo" in body and "F" in [str(m.value) for m in at.metric]
    assert "Gate failed" in body and "risk score 87 exceeds the gate threshold 50" in body
    assert "12 of 12 finding(s) match." in body
    assert "Suggested fix (not applied)" in body and "Recommendations only" in body
    assert "Statement 0 allows Action '\\*' on Resource '\\*'" in body  # escaped Markdown
    assert len(at.get("plotly_chart")) >= 4  # gauge, severity, rules, files (+ trend)
    assert scan["id"] in [sb.value for sb in at.selectbox]  # sidebar scan picker
    assert "FakePassword123!" not in body


def test_findings_filters_call_the_api(api):
    upload(api, "insecure.tf")
    at = run_app()
    at.multiselect[0].set_value(["CRITICAL"]).run()
    assert "2 of 12 finding(s) match." in text_of(at)
    at.multiselect[1].set_value(["AWS-IAM-001"]).run()
    assert "1 of 12 finding(s) match." in text_of(at)


def test_clean_scan_states(api):
    upload(api, "secure.tf")
    body = text_of(run_app())
    assert "No findings in this scan." in body
    assert "Nothing to analyse" in body and "Gate passed" in body


def test_trend_lists_saved_scans(api):
    upload(api, "insecure.tf", source="app")
    upload(api, "secure.tf", source="app")
    at = run_app()
    trend_tables = at.dataframe
    assert any(len(t.value) == 2 for t in trend_tables)


def test_upload_validation_errors_shown(api):
    at = run_app()
    at.text_input[0].set_value("bad<name>")
    at.button[0].click().run()  # form submit without files
    warnings = " ".join(w.value for w in at.warning)
    assert "Choose at least one" in warnings and "Source name may" in warnings
