from pathlib import Path

import pytest

from auditor.adapters.parsers import (
    CloudFormationJsonParser,
    CloudFormationYamlParser,
    TerraformParser,
    default_parsers,
)
from auditor.application.parser_registry import ParserRegistry

ROOT = Path(__file__).resolve().parents[3]
SAMPLES = ROOT / "samples"
FIXTURES = ROOT / "tests" / "fixtures"


@pytest.fixture
def tf() -> TerraformParser:
    return TerraformParser()


@pytest.fixture
def cfn_yaml() -> CloudFormationYamlParser:
    return CloudFormationYamlParser()


@pytest.fixture
def cfn_json() -> CloudFormationJsonParser:
    return CloudFormationJsonParser()


@pytest.fixture
def registry() -> ParserRegistry:
    return ParserRegistry(default_parsers())


def by_name(resources):
    return {r.name: r for r in resources}


def declared_line_contains(path: Path, line: int, text: str) -> bool:
    return text in path.read_text(encoding="utf-8").splitlines()[line - 1]
