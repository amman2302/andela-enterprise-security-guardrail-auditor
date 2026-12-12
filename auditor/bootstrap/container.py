"""Composition root: builds adapters and injects them into use cases.

The only module that knows concrete adapter classes. New parsers are registered in
``build_parser_registry`` and new checks in ``build_check_registry``, nowhere else.

Planned (later prompts): ``build_container(settings) -> Container`` exposing the scan,
query and report use cases with persistence.
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import Engine

from auditor.adapters.checks import builtin_checks
from auditor.adapters.parsers import default_parsers
from auditor.adapters.persistence import (
    check_schema,
    create_db_engine,
    init_schema,
    make_session_factory,
    unit_of_work_factory,
)
from auditor.adapters.policy.yaml_policy_repository import YamlPolicyRepository
from auditor.adapters.scoring import WeightedSeverityScorer, load_scoring_config
from auditor.adapters.system import UtcClock, Uuid4Generator
from auditor.application.check_registry import CheckRegistry
from auditor.application.parser_registry import ParserRegistry
from auditor.application.policy_engine import PolicyEngine
from auditor.application.query_service import QueryService
from auditor.application.scan_service import ScanService
from auditor.bootstrap.settings import Settings, load_settings
from auditor.domain.policy import Policy
from auditor.domain.risk import ScoringConfig
from auditor.ports.outbound.repositories import UnitOfWorkFactory
from auditor.ports.outbound.system import Clock, IdGenerator

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_PATH = PROJECT_ROOT / "rules" / "baseline.yaml"
DEFAULT_SCORING_PATH = PROJECT_ROOT / "rules" / "scoring.yaml"


def build_parser_registry(max_bytes: int | None = None) -> ParserRegistry:
    return ParserRegistry(default_parsers(max_bytes))


def build_check_registry() -> CheckRegistry:
    return CheckRegistry(builtin_checks())


def load_policy(path: Path | None = None) -> Policy:
    return YamlPolicyRepository(path or DEFAULT_POLICY_PATH).load_policy()


def build_policy_engine(clock: Clock | None = None) -> PolicyEngine:
    return PolicyEngine(build_check_registry(), clock or UtcClock())


def load_scoring(path: Path | None = None) -> ScoringConfig:
    return load_scoring_config(path or DEFAULT_SCORING_PATH)


def build_risk_scorer(path: Path | None = None) -> WeightedSeverityScorer:
    return WeightedSeverityScorer(load_scoring(path))


# --- persistence ----------------------------------------------------------------------


def build_engine(settings: Settings | None = None, *, initialise: bool = False) -> Engine:
    """Create the database engine. Schema creation is explicit: pass ``initialise=True``
    (init_db / seed scripts) or call ``init_schema``; otherwise the schema is only checked."""
    settings = settings or load_settings()
    engine = create_db_engine(settings.database_url, echo=settings.database_echo)
    if initialise:
        init_schema(engine)
    else:
        check_schema(engine)
    return engine


def build_uow_factory(engine: Engine, clock: Clock | None = None) -> UnitOfWorkFactory:
    return unit_of_work_factory(make_session_factory(engine), clock or UtcClock())


def build_scan_service(
    uow_factory: UnitOfWorkFactory | None,
    *,
    settings: Settings | None = None,
    clock: Clock | None = None,
    ids: IdGenerator | None = None,
) -> ScanService:
    settings = settings or load_settings()
    clock = clock or UtcClock()
    return ScanService(
        parsers=build_parser_registry(),
        policies=YamlPolicyRepository(settings.policy_path),
        engine=build_policy_engine(clock),
        scorer=build_risk_scorer(settings.scoring_path),
        clock=clock,
        ids=ids or Uuid4Generator(),
        uow_factory=uow_factory,
    )


def build_query_service(uow_factory: UnitOfWorkFactory) -> QueryService:
    return QueryService(uow_factory)
