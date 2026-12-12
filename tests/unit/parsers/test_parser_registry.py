import pytest

from auditor.domain.errors import UnsupportedFormatError
from auditor.domain.value_objects import IaCFormat
from tests.unit.parsers.conftest import FIXTURES, SAMPLES


def test_selects_parser_by_extension_and_content(registry, tmp_path):
    assert registry.parser_for(SAMPLES / "terraform" / "secure.tf").format is IaCFormat.TERRAFORM
    assert (
        registry.parser_for(SAMPLES / "cloudformation" / "secure.yaml").format
        is IaCFormat.CLOUDFORMATION_YAML
    )
    assert (
        registry.parser_for(FIXTURES / "secure_template.json").format
        is IaCFormat.CLOUDFORMATION_JSON
    )
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services:\n  web:\n    image: nginx\n", encoding="utf-8")
    package = tmp_path / "package.json"
    package.write_text('{"name": "app"}', encoding="utf-8")
    assert registry.parser_for(compose) is None
    assert registry.parser_for(package) is None


def test_parse_unsupported_raises_actionable_error(registry, tmp_path):
    f = tmp_path / "notes.txt"
    f.write_text("hello", encoding="utf-8")
    with pytest.raises(UnsupportedFormatError, match="Hint"):
        registry.parse(f, display_name="notes.txt")


def test_discover_walks_samples_deterministically(registry):
    found = [p.relative_to(SAMPLES).as_posix() for p in registry.discover(SAMPLES)]
    assert found == [
        "cloudformation/insecure.yaml",
        "cloudformation/secure.yaml",
        "cloudformation-json/insecure.json",
        "cloudformation-json/secure.json",
        "terraform/insecure.tf",
        "terraform/secure.tf",
    ]


def test_discover_skips_tool_directories(registry, tmp_path):
    (tmp_path / ".terraform").mkdir()
    (tmp_path / ".terraform" / "mod.tf").write_text("", encoding="utf-8")
    (tmp_path / "main.tf").write_text("", encoding="utf-8")
    assert [p.name for p in registry.discover(tmp_path)] == ["main.tf"]


def test_samples_parse_to_expected_counts(registry):
    counts = {p.name: len(registry.parse(p)) for p in registry.discover(SAMPLES)}
    assert counts == {
        "insecure.json": 6,
        "secure.json": 7,
        "insecure.yaml": 6,
        "secure.yaml": 7,
        "insecure.tf": 6,
        "secure.tf": 11,
    }


def test_requires_parsers():
    from auditor.application.parser_registry import ParserRegistry

    with pytest.raises(ValueError):
        ParserRegistry([])
