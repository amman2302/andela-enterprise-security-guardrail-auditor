"""``YamlPolicyRepository``: loads and validates ``rules/baseline.yaml``.

- Loaded with ``yaml.safe_load`` only; size-capped; schema enforced with Pydantic
  (unknown keys rejected, so typos fail loudly instead of silently disabling a control).
- Severities are written in upper case in YAML (``CRITICAL``... ``INFO``).
- The policy ``digest`` (SHA-256 of the file bytes) is stored with every scan so results stay
  reproducible and auditable.
- Whether a referenced check exists is validated by the application ``PolicyEngine``, which
  owns the check registry.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from auditor.domain.errors import PolicyValidationError
from auditor.domain.policy import ANY, CheckSpec, FixGuidance, FrameworkMapping, Policy, Rule
from auditor.domain.value_objects import CloudProvider, Severity

MAX_POLICY_BYTES = 1024 * 1024
_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class _CheckModel(_Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    parameters: dict[str, Any] = Field(default_factory=dict)


class _FixModel(_Strict):
    guidance: str = Field(min_length=1, max_length=4000)
    snippet: str | None = Field(default=None, max_length=8000)
    language: str | None = Field(default=None, pattern=r"^[a-z0-9_+-]{1,20}$")


class _FrameworkModel(_Strict):
    framework: str = Field(min_length=1, max_length=200)
    control: str = Field(min_length=1, max_length=100)

    @field_validator("control", mode="before")
    @classmethod
    def _control_as_text(cls, value: Any) -> Any:
        return str(value) if isinstance(value, int | float) else value


class _RuleModel(_Strict):
    id: str = Field(pattern=r"^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$")
    title: str = Field(min_length=1, max_length=300)
    enabled: bool
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    provider: str
    resource_type: str = Field(pattern=r"^(\*|[a-z][a-z0-9_]*)$")
    check: _CheckModel
    rationale: str = Field(min_length=1, max_length=4000)
    remediation: str = Field(min_length=1, max_length=4000)
    fix: _FixModel | None = None
    frameworks: list[_FrameworkModel] = Field(default_factory=list)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")

    @field_validator("provider")
    @classmethod
    def _known_provider(cls, value: str) -> str:
        allowed = {p.value for p in CloudProvider} | {ANY}
        if value not in allowed:
            raise ValueError(f"must be one of {sorted(allowed)}")
        return value


class _PolicyModel(_Strict):
    schema_version: Literal[1]
    name: str = Field(min_length=1, max_length=100)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    description: str | None = None
    rules: list[_RuleModel] = Field(min_length=1)


def _format_errors(source: str, exc: ValidationError, raw: Any) -> str:
    lines = [f"Policy file '{source}' is invalid:"]
    for err in exc.errors():
        loc = list(err["loc"])
        where = ".".join(str(p) for p in loc)
        if len(loc) >= 2 and loc[0] == "rules" and isinstance(loc[1], int):
            try:
                rule_id = raw["rules"][loc[1]].get("id", "?")
            except (KeyError, IndexError, TypeError, AttributeError):
                rule_id = "?"
            where = f"rule {rule_id} -> " + ".".join(str(p) for p in loc[2:])
        lines.append(f"  - {where}: {err['msg']}")
    return "\n".join(lines)


def parse_policy(text: str, source: str = "<memory>") -> Policy:
    """Parse and validate policy YAML text into a domain ``Policy``."""
    if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
        raise PolicyValidationError(f"Policy file '{source}' exceeds {MAX_POLICY_BYTES} bytes.")
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark else ""
        raise PolicyValidationError(
            f"Policy file '{source}' is not valid YAML{where}. Check indentation and quoting."
        ) from None
    if not isinstance(raw, dict):
        raise PolicyValidationError(f"Policy file '{source}' must be a mapping with 'rules'.")
    try:
        model = _PolicyModel.model_validate(raw)
    except ValidationError as exc:
        raise PolicyValidationError(_format_errors(source, exc, raw)) from None

    rules = []
    for r in model.rules:
        try:
            rules.append(
                Rule(
                    rule_id=r.id,
                    title=r.title,
                    enabled=r.enabled,
                    severity=Severity(r.severity.lower()),
                    provider=r.provider,
                    resource_type=r.resource_type,
                    check=CheckSpec(r.check.name, dict(r.check.parameters)),
                    rationale=r.rationale,
                    remediation=r.remediation,
                    version=r.version,
                    frameworks=tuple(
                        FrameworkMapping(f.framework, f.control) for f in r.frameworks
                    ),
                    fix=FixGuidance(r.fix.guidance, r.fix.snippet, r.fix.language)
                    if r.fix
                    else None,
                )
            )
        except (ValueError, TypeError) as exc:
            raise PolicyValidationError(f"Policy file '{source}': rule {r.id}: {exc}") from None
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    try:
        return Policy(name=model.name, version=model.version, rules=tuple(rules), digest=digest)
    except ValueError as exc:
        raise PolicyValidationError(f"Policy file '{source}': {exc}") from None


class YamlPolicyRepository:
    """``PolicyRepository`` adapter reading one YAML file."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def load_policy(self) -> Policy:
        try:
            size = self._path.stat().st_size
        except OSError:
            raise PolicyValidationError(f"Policy file '{self._path.name}' not found.") from None
        if size > MAX_POLICY_BYTES:
            raise PolicyValidationError(
                f"Policy file '{self._path.name}' exceeds {MAX_POLICY_BYTES} bytes."
            )
        try:
            text = self._path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            raise PolicyValidationError(
                f"Policy file '{self._path.name}' could not be read as UTF-8."
            ) from None
        return parse_policy(text, self._path.name)


__all__ = ["YamlPolicyRepository", "parse_policy", "_SEVERITIES"]
