"""SQLAlchemy implementations of the repository ports and the unit of work.

Every driver error is translated to ``RepositoryError`` with a safe message; the session is
rolled back by the unit of work, so a failed operation never leaves partial data behind.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from types import TracebackType
from typing import Self, TypeVar

from sqlalchemy import ColumnElement, Select, func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, selectinload, sessionmaker

from auditor.adapters.persistence.mappers import (
    apply_scan_to_row,
    finding_to_row,
    row_to_finding,
    row_to_policy,
    row_to_scan,
    rule_to_row,
    severity_counts,
)
from auditor.adapters.persistence.models import FindingRow, PolicySnapshotRow, ScanRow
from auditor.domain.errors import RepositoryError
from auditor.domain.finding import Finding
from auditor.domain.policy import Policy
from auditor.domain.scan import Scan
from auditor.domain.value_objects import ScanStatus
from auditor.ports.outbound.repositories import (
    FindingFilter,
    PolicySnapshot,
    ScanFilter,
    TrendPoint,
)
from auditor.ports.outbound.system import Clock

T = TypeVar("T")


def _guard(action: str, fn: Callable[[], T]) -> T:
    try:
        return fn()
    except RepositoryError:
        raise
    except IntegrityError:
        raise RepositoryError(
            f"Could not {action}: a constraint was violated "
            "(duplicate id or missing parent record)."
        ) from None
    except SQLAlchemyError:
        raise RepositoryError(
            f"Could not {action}: the database is unavailable or returned an error."
        ) from None


class SqlAlchemyScanRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def add(self, scan: Scan) -> None:
        def run() -> None:
            if self._s.get(ScanRow, scan.scan_id) is not None:
                raise RepositoryError(f"Scan '{scan.scan_id}' already exists.")
            self._s.add(apply_scan_to_row(scan, ScanRow()))
            self._s.flush()

        _guard("create the scan", run)

    def update(self, scan: Scan) -> None:
        def run() -> None:
            row = self._s.get(ScanRow, scan.scan_id)
            if row is None:
                raise RepositoryError(f"Scan '{scan.scan_id}' does not exist.")
            apply_scan_to_row(scan, row)
            self._s.flush()

        _guard("update the scan", run)

    def get(self, scan_id: str, *, include_findings: bool = True) -> Scan | None:
        def run() -> Scan | None:
            row = self._s.get(ScanRow, scan_id)
            if row is None:
                return None
            findings = None
            if include_findings:
                findings = [
                    row_to_finding(r)
                    for r in self._s.scalars(
                        _ordered(select(FindingRow).where(FindingRow.scan_id == scan_id))
                    )
                ]
            return row_to_scan(row, findings)

        return _guard("read the scan", run)

    def _filtered(self, query: ScanFilter) -> Select[ScanRow]:
        stmt = select(ScanRow)
        if query.source_name is not None:
            stmt = stmt.where(ScanRow.source_name == query.source_name)
        if query.status is not None:
            stmt = stmt.where(ScanRow.status == query.status.value)
        return stmt

    def list(self, query: ScanFilter | None = None) -> Sequence[Scan]:
        query = query or ScanFilter()
        stmt = (
            self._filtered(query)
            .order_by(ScanRow.created_at.desc(), ScanRow.id.desc())
            .limit(query.limit)
            .offset(query.offset)
        )
        return _guard("list scans", lambda: [row_to_scan(r) for r in self._s.scalars(stmt)])

    def count(self, query: ScanFilter | None = None) -> int:
        query = query or ScanFilter()
        stmt = select(func.count()).select_from(self._filtered(query).subquery())
        return _guard("count scans", lambda: int(self._s.scalar(stmt) or 0))

    def trends(self, *, source_name: str | None = None, limit: int = 30) -> Sequence[TrendPoint]:
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        stmt = select(ScanRow).where(
            ScanRow.status == ScanStatus.COMPLETED.value, ScanRow.risk_score.is_not(None)
        )
        if source_name is not None:
            stmt = stmt.where(ScanRow.source_name == source_name)
        stmt = stmt.order_by(ScanRow.created_at.desc(), ScanRow.id.desc()).limit(limit)

        def run() -> list[TrendPoint]:
            rows = list(self._s.scalars(stmt))
            return [
                TrendPoint(
                    scan_id=r.id,
                    created_at=r.created_at,
                    source_name=r.source_name,
                    risk_score=int(r.risk_score or 0),
                    grade=r.grade or "A",
                    gate_passed=r.gate_status == "pass",
                    finding_count=r.finding_count,
                    severity_counts=severity_counts(r),
                )
                for r in reversed(rows)
            ]

        return _guard("read trends", run)


def _ordered(stmt: Select[FindingRow]) -> Select[FindingRow]:
    return stmt.order_by(
        FindingRow.severity_rank.desc(),
        FindingRow.rule_id,
        FindingRow.file,
        FindingRow.line,
        FindingRow.resource_name,
        FindingRow.id,
    )


class SqlAlchemyFindingsRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def add_many(self, scan_id: str, findings: Sequence[Finding]) -> None:
        def run() -> None:
            if self._s.get(ScanRow, scan_id) is None:
                raise RepositoryError(f"Scan '{scan_id}' does not exist.")
            if any(f.scan_id != scan_id for f in findings):
                raise RepositoryError("Findings must belong to the scan they are saved under.")
            self._s.add_all(finding_to_row(f) for f in findings)
            self._s.flush()

        _guard("save findings", run)

    @staticmethod
    def _conditions(q: FindingFilter) -> list[ColumnElement[bool]]:
        c: list[ColumnElement[bool]] = []
        if q.scan_id is not None:
            c.append(FindingRow.scan_id == q.scan_id)
        if q.rule_ids:
            c.append(FindingRow.rule_id.in_(q.rule_ids))
        if q.severities:
            c.append(FindingRow.severity.in_([s.value for s in q.severities]))
        if q.min_severity is not None:
            c.append(FindingRow.severity_rank >= q.min_severity.rank)
        if q.provider is not None:
            c.append(FindingRow.provider == q.provider)
        if q.resource_type is not None:
            c.append(FindingRow.resource_type == q.resource_type)
        if q.source_file is not None:
            c.append(FindingRow.file == q.source_file)
        return c

    def list(self, query: FindingFilter | None = None) -> Sequence[Finding]:
        query = query or FindingFilter()
        stmt = (
            _ordered(select(FindingRow).where(*self._conditions(query)))
            .limit(query.limit)
            .offset(query.offset)
        )
        return _guard("list findings", lambda: [row_to_finding(r) for r in self._s.scalars(stmt)])

    def count(self, query: FindingFilter | None = None) -> int:
        query = query or FindingFilter()
        stmt = select(func.count(FindingRow.id)).where(*self._conditions(query))
        return _guard("count findings", lambda: int(self._s.scalar(stmt) or 0))


class SqlAlchemyPolicySnapshotRepository:
    def __init__(self, session: Session, clock: Clock) -> None:
        self._s = session
        self._clock = clock

    @staticmethod
    def _info(row: PolicySnapshotRow) -> PolicySnapshot:
        return PolicySnapshot(row.digest, row.name, row.version, row.rule_count, row.created_at)

    def save(self, policy: Policy) -> PolicySnapshot:
        if not policy.digest:
            raise RepositoryError("A policy needs a content digest to be snapshotted.")

        def run() -> PolicySnapshot:
            row = self._s.get(PolicySnapshotRow, policy.digest)
            if row is None:
                row = PolicySnapshotRow(
                    digest=policy.digest,
                    name=policy.name,
                    version=policy.version,
                    rule_count=len(policy.rules),
                    created_at=self._clock.now(),
                    rules=[rule_to_row(r, i) for i, r in enumerate(policy.rules)],
                )
                self._s.add(row)
                self._s.flush()
            return self._info(row)

        return _guard("save the policy snapshot", run)

    def get(self, digest: str) -> Policy | None:
        def run() -> Policy | None:
            row = self._s.scalars(
                select(PolicySnapshotRow)
                .where(PolicySnapshotRow.digest == digest)
                .options(selectinload(PolicySnapshotRow.rules))
            ).one_or_none()
            return row_to_policy(row) if row else None

        return _guard("read the policy snapshot", run)

    def list(self) -> Sequence[PolicySnapshot]:
        stmt = select(PolicySnapshotRow).order_by(PolicySnapshotRow.created_at.desc())
        return _guard(
            "list policy snapshots", lambda: [self._info(r) for r in self._s.scalars(stmt)]
        )


class SqlAlchemyUnitOfWork:
    """``UnitOfWork`` over one SQLAlchemy session. Rolls back unless ``commit()`` was called."""

    scans: SqlAlchemyScanRepository
    findings: SqlAlchemyFindingsRepository
    policies: SqlAlchemyPolicySnapshotRepository

    def __init__(self, session_factory: sessionmaker[Session], clock: Clock) -> None:
        self._factory = session_factory
        self._clock = clock
        self._session: Session | None = None

    def __enter__(self) -> Self:
        self._session = self._factory()
        self.scans = SqlAlchemyScanRepository(self._session)
        self.findings = SqlAlchemyFindingsRepository(self._session)
        self.policies = SqlAlchemyPolicySnapshotRepository(self._session, self._clock)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        session = self._require()
        try:
            session.rollback()  # no-op after commit; discards anything uncommitted
        finally:
            session.close()
            self._session = None

    def _require(self) -> Session:
        if self._session is None:
            raise RuntimeError("UnitOfWork used outside a 'with' block")
        return self._session

    def commit(self) -> None:
        session = self._require()

        def run() -> None:
            try:
                session.commit()
            except SQLAlchemyError:
                session.rollback()
                raise

        _guard("commit the transaction", run)

    def rollback(self) -> None:
        self._require().rollback()


def unit_of_work_factory(
    session_factory: sessionmaker[Session], clock: Clock
) -> Callable[[], SqlAlchemyUnitOfWork]:
    return lambda: SqlAlchemyUnitOfWork(session_factory, clock)
