"""Seed the database with real scans of the shipped samples, spread over recent days, so the
dashboard has history and trends to show. Uses the RunScan use case, never raw SQL.

Idempotent: scans use deterministic ids (``scan_seed_NN_...``); existing ones are skipped.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import Engine

from auditor.adapters.persistence import init_schema
from auditor.adapters.system import FixedClock, UtcClock
from auditor.bootstrap.container import (
    PROJECT_ROOT,
    build_engine,
    build_parser_registry,
    build_scan_service,
    build_uow_factory,
)
from auditor.bootstrap.settings import Settings, load_settings
from auditor.ports.inbound import ScanCommand

SAMPLES = PROJECT_ROOT / "samples"


@dataclass(frozen=True, slots=True)
class SeedScan:
    days_ago: int
    source_name: str
    targets: tuple[str, ...]  # relative to samples/


# A remediation story per application, ending clean; plus one full-repository scan.
SEED_PLAN: tuple[SeedScan, ...] = (
    SeedScan(6, "terraform-app", ("terraform/insecure.tf",)),
    SeedScan(5, "cloudformation-app", ("cloudformation/insecure.yaml",)),
    SeedScan(4, "all-samples", ("terraform", "cloudformation")),
    SeedScan(3, "terraform-app", ("terraform",)),
    SeedScan(2, "cloudformation-app", ("cloudformation",)),
    SeedScan(1, "terraform-app", ("terraform/secure.tf",)),
    SeedScan(0, "cloudformation-app", ("cloudformation/secure.yaml",)),
)


@dataclass(frozen=True, slots=True)
class SeedResult:
    scan_id: str
    source_name: str
    created: bool
    risk_score: int | None
    grade: str | None
    findings: int


class _FixedId:
    def __init__(self, value: str) -> None:
        self._value = value

    def new_id(self) -> str:
        return self._value


def seed(
    settings: Settings | None = None,
    *,
    now: datetime | None = None,
    plan: Sequence[SeedScan] = SEED_PLAN,
    engine: Engine | None = None,
) -> list[SeedResult]:
    """Run the seed plan. Pass ``engine`` to seed an existing engine (tests); otherwise one
    is built from settings. The schema is initialised explicitly either way."""
    settings = settings or load_settings()
    owned = engine is None
    if engine is None:
        engine = build_engine(settings, initialise=True)
    else:
        init_schema(engine)
    try:
        base = (now or UtcClock().now()).replace(microsecond=0)
        parsers = build_parser_registry()
        results: list[SeedResult] = []
        for index, item in enumerate(plan, start=1):
            scan_id = f"scan_seed_{index:02d}_{item.source_name}"
            uow_factory = build_uow_factory(engine)
            with uow_factory() as uow:
                existing = uow.scans.get(scan_id, include_findings=False)
            if existing is not None:
                results.append(
                    SeedResult(
                        scan_id,
                        item.source_name,
                        False,
                        existing.risk.score if existing.risk else None,
                        existing.risk.grade if existing.risk else None,
                        existing.risk.finding_count if existing.risk else 0,
                    )
                )
                continue
            clock = FixedClock(base - timedelta(days=item.days_ago))
            paths: list[Path] = []
            for target in item.targets:
                paths.extend(parsers.discover(SAMPLES / target))
            service = build_scan_service(
                build_uow_factory(engine, clock),
                settings=settings,
                clock=clock,
                ids=_FixedId(scan_id),
            )
            scan = service.execute(
                ScanCommand(
                    source_name=item.source_name, paths=paths, root=SAMPLES, triggered_by="seed"
                )
            )
            results.append(
                SeedResult(
                    scan_id,
                    item.source_name,
                    True,
                    scan.risk.score if scan.risk else None,
                    scan.risk.grade if scan.risk else None,
                    len(scan.findings),
                )
            )
        return results
    finally:
        if owned:
            engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Seed the auditor database with sample scans.")
    parser.add_argument("--database-url", help="Overrides DATABASE_URL for this run.")
    args = parser.parse_args(argv)
    overrides = {"DATABASE_URL": args.database_url} if args.database_url else {}
    settings = load_settings(**overrides)
    for r in seed(settings):
        state = "created" if r.created else "exists "
        print(
            f"{state}  {r.scan_id:<40} score={r.risk_score!s:>4} grade={r.grade} "
            f"findings={r.findings}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
