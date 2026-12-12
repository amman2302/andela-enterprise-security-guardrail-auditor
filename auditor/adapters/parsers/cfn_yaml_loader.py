"""Safe YAML loading for CloudFormation templates.

``CfnSafeLoader`` extends ``yaml.SafeLoader`` (never the full/unsafe loader) and registers
explicit constructors for CloudFormation intrinsic short-form tags. Each tag becomes its
long JSON form, so ``!Ref Env`` == ``{"Ref": "Env"}`` and YAML/JSON templates normalise
identically. Any other tag (e.g. ``!!python/object/apply``) has no constructor and is
rejected. Alias use is capped to stop "billion laughs" style expansion, and timestamps stay
strings (``AWSTemplateFormatVersion: 2010-09-09`` must not become a date).
"""

from __future__ import annotations

from typing import Any

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

MAX_ALIASES = 50

#: short tag -> long-form key
INTRINSIC_TAGS: dict[str, str] = {
    "Ref": "Ref",
    "Condition": "Condition",
    "GetAtt": "Fn::GetAtt",
    "Sub": "Fn::Sub",
    "Join": "Fn::Join",
    "Select": "Fn::Select",
    "Split": "Fn::Split",
    "If": "Fn::If",
    "Equals": "Fn::Equals",
    "And": "Fn::And",
    "Or": "Fn::Or",
    "Not": "Fn::Not",
    "FindInMap": "Fn::FindInMap",
    "GetAZs": "Fn::GetAZs",
    "ImportValue": "Fn::ImportValue",
    "Base64": "Fn::Base64",
    "Cidr": "Fn::Cidr",
    "Transform": "Fn::Transform",
    "Length": "Fn::Length",
    "ToJsonString": "Fn::ToJsonString",
}


class AliasLimitError(yaml.YAMLError):
    """Raised when a document uses more aliases than ``MAX_ALIASES``."""

    def __init__(self, line: int | None) -> None:
        super().__init__("too many YAML aliases")
        self.line = line


class CfnSafeLoader(yaml.SafeLoader):
    """SafeLoader + CloudFormation intrinsic tags + alias cap."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._alias_count = 0

    def compose_node(self, parent: Node | None, index: object) -> Node | None:
        if self.check_event(AliasEvent):
            self._alias_count += 1
            if self._alias_count > MAX_ALIASES:
                event = self.peek_event()  # type: ignore[no-untyped-call]
                raise AliasLimitError(event.start_mark.line + 1 if event.start_mark else None)
        return super().compose_node(parent, index)  # type: ignore[arg-type]


def _intrinsic_constructor(long_name: str):  # type: ignore[no-untyped-def]
    def construct(loader: CfnSafeLoader, node: Node) -> dict[str, Any]:
        value: Any
        if isinstance(node, ScalarNode):
            value = loader.construct_scalar(node)
            if long_name == "Fn::GetAtt" and isinstance(value, str):
                value = value.split(".", 1)
        elif isinstance(node, SequenceNode):
            value = loader.construct_sequence(node, deep=True)
        elif isinstance(node, MappingNode):
            value = loader.construct_mapping(node, deep=True)
        else:  # pragma: no cover - PyYAML only produces the three node kinds
            value = None
        return {long_name: value}

    return construct


for _short, _long in INTRINSIC_TAGS.items():
    CfnSafeLoader.add_constructor(f"!{_short}", _intrinsic_constructor(_long))


def _timestamp_as_string(loader: CfnSafeLoader, node: ScalarNode) -> str:
    return str(loader.construct_scalar(node))


CfnSafeLoader.add_constructor("tag:yaml.org,2002:timestamp", _timestamp_as_string)


def load_template(text: str) -> tuple[Any, dict[str, int]]:
    """Parse YAML text into Python data plus ``{logical_id: line}`` for ``Resources``.

    Raises yaml.YAMLError subclasses (incl. ``AliasLimitError``) for invalid/unsafe input.
    """
    loader = CfnSafeLoader(text)
    try:
        node = loader.get_single_node()
        data = loader.construct_document(node) if node is not None else None
    finally:
        loader.dispose()
    return data, resource_lines(node)


def resource_lines(node: Node | None) -> dict[str, int]:
    """1-based line of each key under the top-level ``Resources`` mapping."""
    lines: dict[str, int] = {}
    if not isinstance(node, MappingNode):
        return lines
    for key, value in node.value:
        if (
            isinstance(key, ScalarNode)
            and key.value == "Resources"
            and isinstance(value, MappingNode)
        ):
            for res_key, _ in value.value:
                if isinstance(res_key, ScalarNode):
                    lines[str(res_key.value)] = res_key.start_mark.line + 1
    return lines


def resource_lines_best_effort(text: str) -> dict[str, int]:
    """Line numbers for JSON templates (JSON is valid YAML flow syntax in nearly all
    real templates). Returns ``{}`` instead of guessing if composition fails."""
    loader = CfnSafeLoader(text)
    try:
        return resource_lines(loader.get_single_node())
    except (yaml.YAMLError, RecursionError):
        return {}
    finally:
        loader.dispose()
