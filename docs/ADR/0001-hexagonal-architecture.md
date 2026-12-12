# ADR-0001: Hexagonal architecture (ports and adapters)

Status: Accepted · Date: 2026-12-12

## Context
The auditor has three entry points (REST API, CLI, future integrations), several input formats,
several clouds, and a database that must move from SQLite to PostgreSQL. Business rules
(evaluation and scoring) must be testable without any of those technologies.

## Decision
- Layers: `domain` (stdlib only) <- `ports` <- `application` <- `adapters` / `api` / `cli` <- `bootstrap`.
- Ports are `typing.Protocol` interfaces: inbound (use cases) and outbound (ParserPort,
  PolicyRepository, ScanRepository, FindingsRepository, RiskScorer,
  ReportExporter, Clock, IdGenerator).
- A single composition root (`auditor/bootstrap/container.py`) wires adapters into use cases.
- Direction is enforced by `tests/architecture/test_dependency_direction.py` and import-linter.

## Consequences
+ Core unit tests need no DB, HTTP or parser library; adapters are swappable.
+ New formats/providers are additive.
- More modules and explicit mapping (ORM <-> domain, Pydantic <-> domain).

## Alternatives
Layered "FastAPI app with services" (faster to start, couples logic to frameworks); Clean
Architecture with more rings (overkill for this size).
