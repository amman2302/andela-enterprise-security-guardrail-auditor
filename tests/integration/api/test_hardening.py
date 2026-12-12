"""Regression tests from the hardening pass (prompt 10)."""

from __future__ import annotations

import asyncio
import json

import pytest

from auditor.api.app import create_app as create_api
from auditor.bootstrap.asgi import build_api_config, build_api_services


def _call(app, scope_headers, chunks):
    """Drive the ASGI app directly with an endless chunked body; return (status, body,
    number of chunks the app pulled)."""
    pulled = 0
    sent: list[dict] = []

    async def receive():
        nonlocal pulled
        pulled += 1
        if pulled > chunks:
            return {"type": "http.disconnect"}
        if pulled == 1:  # valid multipart preamble, then an endless file part
            head = (
                b'--XyZ\r\nContent-Disposition: form-data; name="files"; '
                b'filename="big.tf"\r\nContent-Type: text/plain\r\n\r\n'
            )
            return {"type": "http.request", "body": head, "more_body": True}
        return {"type": "http.request", "body": b"#" * 65536, "more_body": True}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/scans",
        "raw_path": b"/api/v1/scans",
        "query_string": b"",
        "root_path": "",
        "headers": scope_headers,
        "client": ("127.0.0.1", 1),
        "server": ("testserver", 80),
    }
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], json.loads(body), pulled


@pytest.fixture
def app(settings, engine):
    return create_api(build_api_services(settings, engine), build_api_config(settings))


def test_chunked_upload_without_content_length_is_cut_off_early(app):
    headers = [(b"content-type", b"multipart/form-data; boundary=XyZ")]
    status, body, pulled = _call(app, headers, chunks=100_000)  # ~6.5 GB if fully read
    assert status == 413 and body["error"]["code"] == "payload_too_large"
    # 5 MB limit + 256 KB multipart allowance = ~85 chunks of 64 KB; never the whole stream.
    assert pulled < 100


def test_declared_oversized_body_is_rejected_before_reading(app):
    headers = [
        (b"content-type", b"multipart/form-data; boundary=XyZ"),
        (b"content-length", str(50 * 1024 * 1024).encode()),
    ]
    status, body, pulled = _call(app, headers, chunks=10)
    assert status == 413 and body["error"]["code"] == "payload_too_large"
    assert pulled <= 1


def test_oversized_message_names_the_limit(app):
    headers = [(b"content-type", b"multipart/form-data; boundary=XyZ")]
    _, body, _ = _call(app, headers, chunks=1000)
    assert body["error"]["message"] == "Upload exceeds 5 MB."


def test_invalid_content_length_is_rejected(app):
    status, body, _ = _call(app, [(b"content-length", b"12abc")], chunks=1)
    assert status == 400 and body["error"]["code"] == "bad_request"


def test_api_key_never_appears_in_reprs():
    from auditor.api.dependencies import ApiConfig
    from auditor.bootstrap.asgi import build_api_config
    from auditor.bootstrap.settings import Settings

    key = "super-secret-key-0123456789"
    settings = Settings(_env_file=None, AUDITOR_API_KEY=key)
    config = build_api_config(settings)
    assert config.api_key == key
    for obj in (settings, config, ApiConfig(api_key=key)):
        assert key not in repr(obj) and key not in str(obj)
