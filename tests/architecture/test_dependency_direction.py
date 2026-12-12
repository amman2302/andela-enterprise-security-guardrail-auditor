"""Hexagonal dependency-direction checks using only the standard library (ast).

These run with plain ``pytest`` (no import-linter needed) and guard the rules
documented in docs/ARCHITECTURE.md section 4:

    domain       -> stdlib only
    ports        -> domain
    application  -> domain, ports
    adapters     -> domain, ports (never application, api, cli, bootstrap,
                    and never a sibling adapter package)
    api, cli     -> application, ports, domain, bootstrap (not adapters)
    bootstrap    -> anything inside auditor
    dashboard    -> never imports auditor (REST client only)
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.architecture

ROOT = Path(__file__).resolve().parents[2]
PKG = ROOT / "auditor"

FRAMEWORKS = {
    "fastapi",
    "starlette",
    "pydantic",
    "pydantic_settings",
    "sqlalchemy",
    "streamlit",
    "plotly",
    "hcl2",
    "lark",
    "yaml",
    "typer",
    "rich",
    "httpx",
    "requests",
    "boto3",
    "botocore",
    "azure",
    "google",
}

ALLOWED_INTERNAL = {
    "domain": {"domain"},
    "ports": {"domain", "ports"},
    "application": {"domain", "ports", "application"},
    "adapters": {"domain", "ports", "adapters"},
    "api": {"domain", "ports", "application", "bootstrap", "api"},
    "cli": {"domain", "ports", "application", "bootstrap", "cli"},
    "bootstrap": {"domain", "ports", "application", "adapters", "api", "cli", "bootstrap"},
}


def _imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.append(node.module)
    return names


def _layer_files(layer: str) -> list[Path]:
    return sorted((PKG / layer).rglob("*.py"))


@pytest.mark.parametrize("layer", sorted(ALLOWED_INTERNAL))
def test_internal_dependency_direction(layer: str) -> None:
    violations = []
    for file in _layer_files(layer):
        for name in _imports(file):
            parts = name.split(".")
            if parts[0] == "auditor" and len(parts) > 1 and parts[1] not in ALLOWED_INTERNAL[layer]:
                violations.append(f"{file.relative_to(ROOT)} imports {name}")
    assert not violations, "Dependency direction violated:\n" + "\n".join(violations)


@pytest.mark.parametrize("layer", ["domain", "ports", "application"])
def test_core_is_framework_free(layer: str) -> None:
    violations = [
        f"{file.relative_to(ROOT)} imports {name}"
        for file in _layer_files(layer)
        for name in _imports(file)
        if name.split(".")[0] in FRAMEWORKS
    ]
    assert not violations, "Core must not depend on frameworks:\n" + "\n".join(violations)


def test_adapters_do_not_import_each_other() -> None:
    violations = []
    for file in _layer_files("adapters"):
        rel = file.relative_to(PKG / "adapters").parts
        own = rel[0] if len(rel) > 1 else None
        for name in _imports(file):
            parts = name.split(".")
            if parts[:2] == ["auditor", "adapters"] and len(parts) > 2 and parts[2] != own:
                violations.append(f"{file.relative_to(ROOT)} imports {name}")
    assert not violations, "Adapters must be independent:\n" + "\n".join(violations)


def test_dashboard_is_rest_client_only() -> None:
    violations = [
        f"{file.relative_to(ROOT)} imports {name}"
        for file in sorted((ROOT / "dashboard").rglob("*.py"))
        for name in _imports(file)
        if name.split(".")[0] == "auditor"
    ]
    assert not violations, "Dashboard must call the REST API only:\n" + "\n".join(violations)


def test_every_module_imports_cleanly() -> None:
    """All stubs are importable (catches syntax errors and circular imports)."""
    import importlib
    import pkgutil

    import auditor

    failures = []
    for mod in pkgutil.walk_packages(auditor.__path__, prefix="auditor."):
        try:
            importlib.import_module(mod.name)
        except Exception as exc:  # pragma: no cover - reported below
            failures.append(f"{mod.name}: {exc!r}")
    assert not failures, "\n".join(failures)
