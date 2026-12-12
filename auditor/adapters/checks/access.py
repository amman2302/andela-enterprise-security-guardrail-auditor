"""Format-aware attribute helpers used by checks.

Terraform and CloudFormation name the same setting differently (``publicly_accessible`` vs
``PubliclyAccessible``) and model some settings as separate resources. These helpers keep
that knowledge in the check adapters.
"""

from __future__ import annotations

import json
import re
from typing import Any

from auditor.domain.resource import Resource
from auditor.domain.value_objects import IaCFormat, UnresolvedValue


class _Missing:
    def __repr__(self) -> str:
        return "MISSING"


MISSING: Any = _Missing()


def is_cfn(resource: Resource) -> bool:
    return resource.source_format in (IaCFormat.CLOUDFORMATION_YAML, IaCFormat.CLOUDFORMATION_JSON)


def attr(resource: Resource, terraform: str, cloudformation: str) -> Any:
    """Top-level attribute by its format-specific name, or MISSING."""
    key = cloudformation if is_cfn(resource) else terraform
    return resource.attributes.get(key, MISSING)


def dig(value: Any, *path: str | int) -> Any:
    """Walk dicts/lists; Terraform blocks are lists, so an int index or an implicit [0]
    is applied when a key is requested on a list. Returns MISSING if absent."""
    current = value
    for step in path:
        if isinstance(current, list) and isinstance(step, str):
            current = current[0] if current else MISSING
        if isinstance(step, int):
            if not isinstance(current, list) or step >= len(current):
                return MISSING
            current = current[step]
        elif isinstance(current, dict):
            current = current.get(step, MISSING)
        else:
            return MISSING
        if current is MISSING:
            return MISSING
    return current


def as_bool(value: Any) -> bool | None | UnresolvedValue:
    """True/False for literals (incl. "true"/"false" strings), None if missing/other,
    or the UnresolvedValue itself."""
    if isinstance(value, UnresolvedValue):
        return value
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return None


def as_int(value: Any) -> int | None | UnresolvedValue:
    if isinstance(value, UnresolvedValue):
        return value
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value)
    return None


def as_list(value: Any) -> list[Any]:
    if value is MISSING or value is None:
        return []
    return value if isinstance(value, list) else [value]


def has_unresolved(value: Any) -> bool:
    if isinstance(value, UnresolvedValue):
        return True
    if isinstance(value, dict):
        return any(has_unresolved(v) for v in value.values())
    if isinstance(value, list):
        return any(has_unresolved(v) for v in value)
    return False


def references(value: Any, target: Resource, literal_names: tuple[str, ...] = ()) -> bool:
    """True if ``value`` points at ``target`` (TF ``type.name.attr``, CFN Ref/GetAtt, or a
    literal equal to one of the target's literal identifiers such as the bucket name)."""
    if isinstance(value, UnresolvedValue):
        if value.origin == "terraform":
            pattern = rf"^{re.escape(target.native_type)}\.{re.escape(target.name)}(\.\w+)?$"
            return bool(re.match(pattern, value.expression.strip()))
        try:
            parsed = json.loads(value.expression)
        except ValueError:
            return False
        if isinstance(parsed, dict):
            if parsed.get("Ref") == target.name:
                return True
            get_att = parsed.get("Fn::GetAtt")
            return isinstance(get_att, list) and bool(get_att) and get_att[0] == target.name
        return False
    return isinstance(value, str) and bool(value) and value in literal_names


def literal_names(resource: Resource, *keys: str) -> tuple[str, ...]:
    return tuple(v for k in keys if isinstance(v := resource.attributes.get(k), str) and v)


def related(
    context_resources: list[Resource],
    target: Resource,
    link_keys: tuple[str, ...],
    name_keys: tuple[str, ...] = (),
) -> list[Resource]:
    """Resources (already filtered by type) whose ``link_keys`` attribute references target."""
    names = literal_names(target, *name_keys)
    return [
        r
        for r in context_resources
        if any(references(r.attributes.get(k, MISSING), target, names) for k in link_keys)
    ]


def short(value: Any) -> str:
    """Safe, short description of a value for messages/evidence (never secrets: callers
    only pass ports, CIDRs, flags and attribute names)."""
    if isinstance(value, UnresolvedValue):
        return f"unresolved({value.origin})"
    return str(value)[:120]
