"""CloudFormation parsers for YAML and JSON templates.

Both produce identical ``Resource`` shapes:

- ``resource_type`` from ``CLOUDFORMATION_TYPE_MAP`` (``AWS::RDS::DBInstance`` ->
  ``aws_rds_instance``); ``native_type`` keeps the original.
- ``attributes`` = ``Properties`` with property names as written in the template.
- Intrinsic functions (``Ref``, ``Fn::Sub``, ``Fn::GetAtt``...) become
  ``UnresolvedValue`` because they depend on deployment-time inputs (parameter defaults
  can be overridden, so they are not treated as resolved).
- ``Tags`` (list of Key/Value) become ``tags`` when the values are literal strings.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from auditor.adapters.parsers._io import DEFAULT_MAX_BYTES, display_name_for, read_text, sniff
from auditor.adapters.parsers.cfn_yaml_loader import (
    AliasLimitError,
    load_template,
    resource_lines_best_effort,
)
from auditor.domain.errors import ParseError
from auditor.domain.resource import Resource
from auditor.domain.resource_types import normalize_resource_type, provider_for
from auditor.domain.services.redaction import redact_with_report
from auditor.domain.value_objects import IaCFormat, UnresolvedValue

_YAML_RESOURCES = re.compile(r"^Resources\s*:", re.MULTILINE)
_LOGICAL_ID = re.compile(r"^[A-Za-z0-9]{1,255}$")
_HINT_STRUCTURE = (
    "A CloudFormation template needs a top-level 'Resources' mapping whose "
    "entries each have a 'Type' such as 'AWS::S3::Bucket'."
)


def _is_intrinsic(value: dict[str, Any]) -> str | None:
    if len(value) != 1:
        return None
    key = next(iter(value))
    if key in ("Ref", "Condition") or (isinstance(key, str) and key.startswith("Fn::")):
        return key
    return None


def _convert(value: Any) -> Any:
    if isinstance(value, dict):
        intrinsic = _is_intrinsic(value)
        if intrinsic:
            expression = json.dumps(value, default=str, separators=(",", ":"), sort_keys=True)
            return UnresolvedValue(expression, intrinsic)
        return {str(k): _convert(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_convert(v) for v in value]
    return value


def _literal_tags(properties: dict[str, Any]) -> dict[str, str]:
    tags = properties.get("Tags")
    if not isinstance(tags, list):
        return {}
    out: dict[str, str] = {}
    for tag in tags:
        if (
            isinstance(tag, dict)
            and isinstance(tag.get("Key"), str)
            and isinstance(tag.get("Value"), str)
        ):
            out[tag["Key"]] = tag["Value"]
    return out


def build_resources(
    template: Any, lines: dict[str, int], display: str, source_format: IaCFormat
) -> list[Resource]:
    """Validate template structure and normalise its resources."""
    if not isinstance(template, dict):
        raise ParseError(display, "Template root must be a mapping/object.", _HINT_STRUCTURE)
    resources_section = template.get("Resources")
    if not isinstance(resources_section, dict) or not resources_section:
        raise ParseError(display, "Template has no non-empty 'Resources' section.", _HINT_STRUCTURE)

    resources: list[Resource] = []
    for logical_id, definition in resources_section.items():
        logical = str(logical_id)
        line = lines.get(logical)
        if not _LOGICAL_ID.match(logical):
            raise ParseError(
                display,
                f"Logical id '{logical[:64]}' is not alphanumeric.",
                "CloudFormation logical ids may contain only A-Z, a-z and 0-9.",
                line=line,
            )
        if not isinstance(definition, dict) or not isinstance(definition.get("Type"), str):
            raise ParseError(
                display, f"Resource '{logical}' has no 'Type'.", _HINT_STRUCTURE, line=line
            )
        native_type = definition["Type"]
        properties = definition.get("Properties", {})
        if properties is None:
            properties = {}
        if not isinstance(properties, dict):
            raise ParseError(
                display,
                f"'Properties' of resource '{logical}' must be a mapping.",
                "Indent properties as key/value pairs under 'Properties'.",
                line=line,
            )
        attributes, hits = redact_with_report(_convert(properties))
        resources.append(
            Resource.create(
                provider=provider_for(native_type, source_format),
                resource_type=normalize_resource_type(native_type, source_format),
                name=logical,
                attributes=attributes,
                source_file=display,
                source_format=source_format,
                native_type=native_type,
                source_line=line,
                tags=_literal_tags(attributes),
                secret_hits=tuple(hits),
            )
        )
    return resources


class CloudFormationYamlParser:
    """``ParserPort`` adapter for CloudFormation YAML (``.yaml`` / ``.yml``)."""

    def __init__(self, max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self._max_bytes = max_bytes

    @property
    def format(self) -> IaCFormat:
        return IaCFormat.CLOUDFORMATION_YAML

    def supports(self, path: Path) -> bool:
        if path.suffix.lower() not in (".yaml", ".yml") or not path.is_file():
            return False
        head = sniff(path)
        return "AWSTemplateFormatVersion" in head or (
            bool(_YAML_RESOURCES.search(head)) and "AWS::" in head
        )

    def parse(self, path: Path, *, display_name: str | None = None) -> list[Resource]:
        display = display_name_for(path, display_name)
        text = read_text(path, display, self._max_bytes)
        try:
            template, lines = load_template(text)
        except AliasLimitError as exc:
            raise ParseError(
                display,
                "Template uses too many YAML aliases.",
                "Remove anchors/aliases (&/*); CloudFormation does not need them.",
                line=exc.line,
            ) from None
        except yaml.constructor.ConstructorError as exc:
            mark = exc.problem_mark
            raise ParseError(
                display,
                "Unsupported or unsafe YAML tag.",
                "Only standard YAML and CloudFormation intrinsic tags (!Ref, !Sub, !GetAtt, "
                "!Join, !If, ...) are allowed.",
                line=mark.line + 1 if mark else None,
                column=mark.column + 1 if mark else None,
            ) from None
        except yaml.MarkedYAMLError as exc:
            mark = exc.problem_mark
            problem = (exc.problem or "invalid YAML").rstrip(".")
            raise ParseError(
                display,
                f"Invalid YAML syntax: {problem}.",
                "Check indentation and quoting near the reported position.",
                line=mark.line + 1 if mark else None,
                column=mark.column + 1 if mark else None,
            ) from None
        except (yaml.YAMLError, RecursionError):
            raise ParseError(
                display,
                "The YAML could not be parsed safely.",
                "Check that the file is a single valid YAML document.",
            ) from None
        return build_resources(template, lines, display, IaCFormat.CLOUDFORMATION_YAML)


class CloudFormationJsonParser:
    """``ParserPort`` adapter for CloudFormation JSON (``.json``)."""

    def __init__(self, max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self._max_bytes = max_bytes

    @property
    def format(self) -> IaCFormat:
        return IaCFormat.CLOUDFORMATION_JSON

    def supports(self, path: Path) -> bool:
        if path.suffix.lower() != ".json" or not path.is_file():
            return False
        head = sniff(path)
        return '"AWSTemplateFormatVersion"' in head or ('"Resources"' in head and '"AWS::' in head)

    def parse(self, path: Path, *, display_name: str | None = None) -> list[Resource]:
        display = display_name_for(path, display_name)
        text = read_text(path, display, self._max_bytes)
        try:
            template = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(
                display,
                f"Invalid JSON: {exc.msg}.",
                "Check commas, quotes and brackets near the reported position.",
                line=exc.lineno,
                column=exc.colno,
            ) from None
        except RecursionError:
            raise ParseError(
                display, "JSON is nested too deeply.", "Simplify the template structure."
            ) from None
        lines = resource_lines_best_effort(text)
        return build_resources(template, lines, display, IaCFormat.CLOUDFORMATION_JSON)
