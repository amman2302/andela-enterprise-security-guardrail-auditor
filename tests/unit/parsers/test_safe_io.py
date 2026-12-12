"""Safe file reading used by every parser: size cap, binary and encoding checks, no content
in error messages (hardening pass regression tests)."""

from __future__ import annotations

import pytest

from auditor.adapters.parsers._io import read_text, sniff
from auditor.domain.errors import ParseError


def test_reads_utf8_and_strips_bom(tmp_path):
    f = tmp_path / "a.tf"
    f.write_bytes(b"\xef\xbb\xbfresource {}\n")
    assert read_text(f, "a.tf", 1024) == "resource {}\n"


def test_size_limit_is_enforced_before_reading(tmp_path):
    f = tmp_path / "big.tf"
    f.write_bytes(b"#" * 2048)
    with pytest.raises(ParseError, match="limit is 1024 bytes") as err:
        read_text(f, "big.tf", 1024)
    assert "###" not in str(err.value)


def test_binary_is_rejected(tmp_path):
    f = tmp_path / "bin.tf"
    f.write_bytes(b"abc\x00def")
    with pytest.raises(ParseError, match="binary"):
        read_text(f, "bin.tf", 1024)


def test_invalid_utf8_reports_line_without_content(tmp_path):
    f = tmp_path / "latin.yaml"
    f.write_bytes(b"a: 1\nsecret: caf\xe9-SuperSecret\n")
    with pytest.raises(ParseError) as err:
        read_text(f, "latin.yaml", 1024)
    assert err.value.line == 2 and "SuperSecret" not in str(err.value)


def test_missing_file_and_directory(tmp_path):
    with pytest.raises(ParseError, match="not a regular file"):
        read_text(tmp_path, "dir", 1024)
    with pytest.raises(ParseError):
        read_text(tmp_path / "nope.tf", "nope.tf", 1024)


def test_sniff_is_bounded_and_never_raises(tmp_path):
    f = tmp_path / "x.json"
    f.write_bytes(b"{" + b" " * 300_000)
    assert len(sniff(f)) <= 128 * 1024
    assert sniff(tmp_path / "missing.json") == ""
