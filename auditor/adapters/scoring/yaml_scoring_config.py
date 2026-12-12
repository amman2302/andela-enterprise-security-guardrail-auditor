"""Loads and validates ``rules/scoring.yaml`` into a domain ``ScoringConfig``."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from auditor.domain.errors import PolicyValidationError
from auditor.domain.risk import GateConfig, GradeBand, ScoringConfig
from auditor.domain.value_objects import Severity

MAX_CONFIG_BYTES = 64 * 1024
_SeverityName = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _Weights(_Strict):
    CRITICAL: float = Field(ge=0, le=1000)
    HIGH: float = Field(ge=0, le=1000)
    MEDIUM: float = Field(ge=0, le=1000)
    LOW: float = Field(ge=0, le=1000)
    INFO: float = Field(ge=0, le=1000)


class _Band(_Strict):
    grade: Literal["A", "B", "C", "D", "F"]
    max_score: int = Field(ge=0, le=100)


class _Gate(_Strict):
    max_score: int | None = Field(default=None, ge=0, le=100)
    fail_on_severity: _SeverityName | None = None


class _ScoringModel(_Strict):
    schema_version: Literal[1]
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    description: str = ""
    weights: _Weights
    k: float = Field(gt=0, le=10_000)
    grades: list[_Band] = Field(min_length=1, max_length=5)
    gate: _Gate = _Gate()


def parse_scoring_config(text: str, source: str = "<memory>") -> ScoringConfig:
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise PolicyValidationError(f"Scoring file '{source}' exceeds {MAX_CONFIG_BYTES} bytes.")
    try:
        raw: Any = yaml.safe_load(text)
    except yaml.YAMLError:
        raise PolicyValidationError(f"Scoring file '{source}' is not valid YAML.") from None
    if not isinstance(raw, dict):
        raise PolicyValidationError(f"Scoring file '{source}' must be a mapping.")
    try:
        model = _ScoringModel.model_validate(raw)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
        raise PolicyValidationError(f"Scoring file '{source}' is invalid: {details}") from None
    try:
        return ScoringConfig(
            weights={Severity(k.lower()): v for k, v in model.weights.model_dump().items()},
            k=model.k,
            grade_bands=tuple(GradeBand(b.grade, b.max_score) for b in model.grades),
            gate=GateConfig(
                max_score=model.gate.max_score,
                fail_on_severity=Severity(model.gate.fail_on_severity.lower())
                if model.gate.fail_on_severity
                else None,
            ),
            version=model.version,
        )
    except ValueError as exc:
        raise PolicyValidationError(f"Scoring file '{source}' is invalid: {exc}") from None


def load_scoring_config(path: Path) -> ScoringConfig:
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise PolicyValidationError(f"Scoring file '{path.name}' exceeds the size limit.")
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        raise PolicyValidationError(f"Scoring file '{path.name}' not found.") from None
    return parse_scoring_config(text, path.name)
