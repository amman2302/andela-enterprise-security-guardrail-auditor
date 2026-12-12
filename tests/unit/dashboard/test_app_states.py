"""Streamlit AppTest smoke test of the API-down state (no server running)."""

from __future__ import annotations

from pathlib import Path

import pytest

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
APP = Path(__file__).resolve().parents[3] / "dashboard" / "app.py"


def test_api_down_state_is_clear(monkeypatch):
    monkeypatch.setenv("AUDITOR_API_BASE_URL", "http://127.0.0.1:9")  # nothing listens here
    monkeypatch.delenv("AUDITOR_API_KEY", raising=False)
    at = AppTest.from_file(str(APP), default_timeout=30).run()
    assert not at.exception
    errors = " ".join(e.value for e in at.error)
    assert "not reachable" in errors and "run-api" in errors
    assert [b.label for b in at.button] == ["Retry"]
    assert not at.tabs  # nothing else rendered while the API is down
