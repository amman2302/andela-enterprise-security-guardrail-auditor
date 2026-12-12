"""Terraform HCL parser (python-hcl2).

Pure parsing: no ``terraform init``, no providers, no evaluation. Values are mapped as:

- string literals -> Python ``str`` (HCL escapes decoded)
- numbers / booleans / null -> Python values
- anything that needs evaluation (``var.x``, ``aws_s3_bucket.b.id``, ``"web-${var.env}"``,
  ``jsonencode(...)``) -> ``UnresolvedValue(expression, "terraform")``
- nested blocks (``ingress``, ``egress``, ``versioning``...) -> list of dicts, even when the
  block appears once, because Terraform allows repetition
- ``policy`` / ``assume_role_policy`` string literals holding JSON -> decoded dict

Line numbers come from locating the unique ``resource "type" "name" {`` header; if it is
not found exactly once, ``source_line`` is ``None`` rather than a guess.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import hcl2
from hcl2.utils import SerializationOptions
from lark.exceptions import LarkError, UnexpectedInput

from auditor.adapters.parsers._io import DEFAULT_MAX_BYTES, display_name_for, read_text
from auditor.domain.errors import ParseError
from auditor.domain.resource import Resource
from auditor.domain.resource_types import normalize_resource_type, provider_for
from auditor.domain.services.redaction import redact_with_report
from auditor.domain.value_objects import IaCFormat, UnresolvedValue

_OPTIONS = SerializationOptions(with_comments=False, with_meta=False, preserve_heredocs=False)
_INTERPOLATION = re.compile(r"(?<!\$)\$\{|(?<!%)%\{")
_ESCAPE = re.compile(r'\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[nrt"\\])')
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
_JSON_POLICY_KEYS = frozenset({"policy", "assume_role_policy"})


def _unescape(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        token = match.group(1)
        if token[0] in "uU":
            return chr(int(token[1:], 16))
        return _SIMPLE_ESCAPES[token]

    return _ESCAPE.sub(repl, text).replace("$${", "${").replace("%%{", "%{")


def _unquote(label: str) -> str:
    if len(label) >= 2 and label[0] == label[-1] == '"':
        return _unescape(label[1:-1])
    return label


def _convert_string(raw: str) -> Any:
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        inner = raw[1:-1]
        if _INTERPOLATION.search(inner):
            return UnresolvedValue(inner, "terraform")
        return _unescape(inner)
    if raw.startswith("${") and raw.endswith("}"):
        return UnresolvedValue(raw[2:-1].strip() or raw, "terraform")
    return raw


def _convert(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            _unquote(str(k)): _convert(v)
            for k, v in value.items()
            if not (str(k).startswith("__") and str(k).endswith("__"))
        }
    if isinstance(value, list):
        return [_convert(v) for v in value]
    if isinstance(value, str):
        return _convert_string(value)
    return value


def _decode_json_policies(attributes: dict[str, Any]) -> dict[str, Any]:
    for key in _JSON_POLICY_KEYS & attributes.keys():
        value = attributes[key]
        if isinstance(value, str) and value.lstrip().startswith("{"):
            try:
                decoded = json.loads(value)
            except ValueError:
                continue
            if isinstance(decoded, dict):
                attributes[key] = decoded
    return attributes


def _literal_tags(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): v for k, v in value.items() if isinstance(v, str)}


def _declaration_line(text: str, native_type: str, name: str) -> int | None:
    pattern = re.compile(
        rf'^[ \t]*resource[ \t]+"?{re.escape(native_type)}"?[ \t]+"?{re.escape(name)}"?[ \t]*\{{',
        re.MULTILINE,
    )
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        return None
    return text.count("\n", 0, matches[0].start()) + 1


class TerraformParser:
    """``ParserPort`` adapter for Terraform ``.tf`` files."""

    def __init__(self, max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self._max_bytes = max_bytes

    @property
    def format(self) -> IaCFormat:
        return IaCFormat.TERRAFORM

    def supports(self, path: Path) -> bool:
        return path.suffix.lower() == ".tf" and path.is_file()

    def parse(self, path: Path, *, display_name: str | None = None) -> list[Resource]:
        display = display_name_for(path, display_name)
        text = read_text(path, display, self._max_bytes)
        try:
            document = hcl2.loads(text, serialization_options=_OPTIONS)
        except UnexpectedInput as exc:
            raise ParseError(
                display,
                "Invalid HCL syntax.",
                "Fix the syntax near the reported position (terraform fmt / terraform validate "
                "will point at it).",
                line=getattr(exc, "line", None) if getattr(exc, "line", -1) > 0 else None,
                column=getattr(exc, "column", None) if getattr(exc, "column", -1) > 0 else None,
            ) from None
        except (LarkError, ValueError, TypeError, RecursionError):
            raise ParseError(
                display,
                "The HCL parser could not read this file.",
                "Check that the file is valid Terraform 0.12+ syntax.",
            ) from None

        resources: list[Resource] = []
        for entry in document.get("resource") or []:
            if not isinstance(entry, dict):
                continue
            for raw_type, by_name in entry.items():
                native_type = _unquote(str(raw_type))
                if not isinstance(by_name, dict):
                    continue
                for raw_name, body in by_name.items():
                    name = _unquote(str(raw_name))
                    converted = _convert(body)
                    attributes = converted if isinstance(converted, dict) else {}
                    attributes, hits = redact_with_report(_decode_json_policies(attributes))
                    resources.append(
                        Resource.create(
                            provider=provider_for(native_type, IaCFormat.TERRAFORM),
                            resource_type=normalize_resource_type(native_type, IaCFormat.TERRAFORM),
                            name=name,
                            attributes=attributes,
                            source_file=display,
                            source_format=IaCFormat.TERRAFORM,
                            native_type=native_type,
                            source_line=_declaration_line(text, native_type, name),
                            tags=_literal_tags(attributes.get("tags")),
                            secret_hits=tuple(hits),
                        )
                    )
        return resources
