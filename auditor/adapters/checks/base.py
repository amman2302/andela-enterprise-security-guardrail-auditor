"""Shared base class and parameter validation for check adapters."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, ClassVar

from auditor.domain.evaluation import CheckResult, CheckScope, EvaluationContext
from auditor.domain.resource import Resource


@dataclass(frozen=True, slots=True)
class Param:
    """Declares one accepted parameter: expected type(s), default and optional validator."""

    types: tuple[type, ...]
    default: Any
    validate: Callable[[Any], bool] | None = None
    help: str = ""


def int_list(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 65535 for v in value
    )


def str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and v for v in value)


def positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 1024


class BaseCheck:
    """Base for checks. Subclasses set NAME/DESCRIPTION/SCOPE/PARAMETERS and implement
    ``check_resource`` (RESOURCE scope) or override ``run`` (SCAN scope)."""

    NAME: ClassVar[str] = ""
    DESCRIPTION: ClassVar[str] = ""
    SCOPE: ClassVar[CheckScope] = CheckScope.RESOURCE
    PARAMETERS: ClassVar[dict[str, Param]] = {}

    @property
    def name(self) -> str:
        return self.NAME

    @property
    def scope(self) -> CheckScope:
        return self.SCOPE

    @property
    def description(self) -> str:
        return self.DESCRIPTION

    def validate_parameters(self, parameters: Mapping[str, Any]) -> None:
        unknown = sorted(set(parameters) - set(self.PARAMETERS))
        if unknown:
            allowed = ", ".join(sorted(self.PARAMETERS)) or "none"
            raise ValueError(f"unknown parameter(s) {', '.join(unknown)}; allowed: {allowed}")
        for key, value in parameters.items():
            spec = self.PARAMETERS[key]
            bad_bool = isinstance(value, bool) and bool not in spec.types
            if (
                bad_bool
                or not isinstance(value, spec.types)
                or (spec.validate is not None and not spec.validate(value))
            ):
                raise ValueError(f"parameter '{key}' is invalid. {spec.help}".strip())

    def params(self, parameters: Mapping[str, Any]) -> dict[str, Any]:
        """Parameters merged over declared defaults."""
        merged = {k: p.default for k, p in self.PARAMETERS.items()}
        merged.update(parameters)
        return merged

    def run(
        self,
        targets: Sequence[Resource],
        context: EvaluationContext,
        parameters: Mapping[str, Any],
    ) -> list[CheckResult]:
        params = self.params(parameters)
        results = []
        for resource in targets:
            result = self.check_resource(resource, context, params)
            if result is not None:
                results.append(result)
        return results

    def check_resource(
        self, resource: Resource, context: EvaluationContext, params: dict[str, Any]
    ) -> CheckResult | None:
        raise NotImplementedError
