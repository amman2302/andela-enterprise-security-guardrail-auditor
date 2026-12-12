"""RunScan use case: parse -> evaluate -> score -> (optionally) persist.

Depends only on ports (``ParserRegistry`` is application code; parsers, policy source,
engine, scorer and the unit of work are injected). Parse failures are recorded on the scan
with safe messages and the remaining files are still scanned. If the policy is invalid the
scan is marked FAILED. Persistence is one transaction: policy snapshot, scan and findings are
committed together or not at all.
"""

from __future__ import annotations

from pathlib import Path

from auditor.application.parser_registry import ParserRegistry
from auditor.domain.errors import ParseError, PolicyValidationError, UnsupportedFormatError
from auditor.domain.policy import Policy
from auditor.domain.resource import Resource
from auditor.domain.scan import Scan
from auditor.ports.inbound import EvaluatePolicyUseCase, ScanCommand
from auditor.ports.outbound.repositories import PolicyRepository, UnitOfWorkFactory
from auditor.ports.outbound.scoring import RiskScorer
from auditor.ports.outbound.system import Clock, IdGenerator


class ScanService:
    """Implements ``RunScanUseCase``."""

    def __init__(
        self,
        *,
        parsers: ParserRegistry,
        policies: PolicyRepository,
        engine: EvaluatePolicyUseCase,
        scorer: RiskScorer,
        clock: Clock,
        ids: IdGenerator,
        uow_factory: UnitOfWorkFactory | None = None,
    ) -> None:
        self._parsers = parsers
        self._policies = policies
        self._engine = engine
        self._scorer = scorer
        self._clock = clock
        self._ids = ids
        self._uow_factory = uow_factory

    @staticmethod
    def _display_name(path: Path, root: Path | None) -> str:
        if root is not None:
            try:
                return path.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                pass
        return path.name

    def execute(self, command: ScanCommand) -> Scan:
        scan = Scan.new(
            scan_id=self._ids.new_id(),
            source_name=command.source_name,
            triggered_by=command.triggered_by,
            now=self._clock.now(),
        )
        scan.start(self._clock.now())
        resources: list[Resource] = []
        errors: list[str] = []
        paths = sorted(set(command.paths), key=lambda p: self._display_name(p, command.root))
        for path in paths:
            name = self._display_name(path, command.root)
            try:
                resources.extend(self._parsers.parse(path, display_name=name))
            except (ParseError, UnsupportedFormatError) as exc:
                errors.append(str(exc))
        try:
            policy = self._policies.load_policy()
            result = self._engine.evaluate(policy, resources, scan_id=scan.scan_id)
        except PolicyValidationError as exc:
            scan.fail(now=self._clock.now(), reason=f"Policy is invalid: {exc}"[:2000])
            if command.persist:
                self._persist(scan, policy=None)
            return scan
        risk = self._scorer.assess(result.findings, resources)
        scan.complete(
            now=self._clock.now(),
            file_count=len(paths),
            resource_count=len(resources),
            findings=result.findings,
            risk=risk,
            policy_version=f"{policy.name}@{policy.version}",
            policy_digest=policy.digest,
            errors=[*errors, *result.errors],
            unknown_count=len(result.unknowns),
        )
        if command.persist:
            self._persist(scan, policy=policy)
        return scan

    def _persist(self, scan: Scan, *, policy: Policy | None) -> None:
        if self._uow_factory is None:
            return
        with self._uow_factory() as uow:
            if policy is not None and policy.digest:
                uow.policies.save(policy)
            uow.scans.add(scan)
            if scan.findings:
                uow.findings.add_many(scan.scan_id, scan.findings)
            uow.commit()
