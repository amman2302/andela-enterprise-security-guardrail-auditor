"""ORM tables. These classes never leave this adapter; repositories map them to/from
domain objects (``auditor.adapters.persistence.mappers``)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator


class UtcDateTime(TypeDecorator[datetime]):
    """Stores aware datetimes as UTC and always returns them timezone-aware (UTC).

    SQLite has no timezone type and would otherwise return naive values.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetimes are not stored; use timezone-aware values")
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON}


class SchemaInfoRow(Base):
    __tablename__ = "schema_info"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)


class PolicySnapshotRow(Base):
    """Immutable snapshot of a policy, keyed by the sha256 digest of its YAML."""

    __tablename__ = "policy_snapshots"

    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_count: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime(), nullable=False)

    rules: Mapped[list[PolicyRuleRow]] = relationship(
        back_populates="snapshot", cascade="all, delete-orphan", order_by="PolicyRuleRow.position"
    )


class PolicyRuleRow(Base):
    """One rule as it was in a snapshot (queryable columns + full definition JSON)."""

    __tablename__ = "policy_rules"

    snapshot_digest: Mapped[str] = mapped_column(
        ForeignKey("policy_snapshots.digest", ondelete="CASCADE"), primary_key=True
    )
    rule_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    position: Mapped[int] = mapped_column(Integer, nullable=False)  # order in the policy file
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(128), nullable=False)
    check_name: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    definition: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)

    snapshot: Mapped[PolicySnapshotRow] = relationship(back_populates="rules")


class ScanRow(Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "risk_score IS NULL OR (risk_score BETWEEN 0 AND 100)", name="ck_scans_risk_score"
        ),
        CheckConstraint("file_count >= 0 AND resource_count >= 0", name="ck_scans_counts"),
        Index("ix_scans_created_at", "created_at"),
        Index("ix_scans_source_created", "source_name", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime(), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(UtcDateTime())
    completed_at: Mapped[datetime | None] = mapped_column(UtcDateTime())
    source_name: Mapped[str] = mapped_column(String(256), nullable=False)
    triggered_by: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    file_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    resource_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unknown_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_score: Mapped[int | None] = mapped_column(Integer)
    grade: Mapped[str | None] = mapped_column(String(1))
    gate_status: Mapped[str | None] = mapped_column(String(8))  # "pass" | "fail"
    policy_version: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    policy_digest: Mapped[str | None] = mapped_column(
        ForeignKey("policy_snapshots.digest", ondelete="RESTRICT")
    )
    # Summary metadata: severity counts, risk breakdowns, gate reasons, errors.
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    findings: Mapped[list[FindingRow]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (
        ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        CheckConstraint("severity_rank BETWEEN 0 AND 4", name="ck_findings_severity_rank"),
        CheckConstraint("line IS NULL OR line >= 1", name="ck_findings_line"),
        Index("ix_findings_scan_severity", "scan_id", "severity_rank"),
        Index("ix_findings_rule", "rule_id"),
        Index("ix_findings_resource_type", "resource_type"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    severity_rank: Mapped[int] = mapped_column(Integer, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_name: Mapped[str] = mapped_column(String(256), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64))
    file: Mapped[str] = mapped_column(String(1024), nullable=False)
    line: Mapped[int | None] = mapped_column(Integer)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    frameworks: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    fix_guidance: Mapped[str | None] = mapped_column(Text)
    fix_snippet: Mapped[str | None] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    detected_at: Mapped[datetime] = mapped_column(UtcDateTime(), nullable=False)

    scan: Mapped[ScanRow] = relationship(back_populates="findings")


__all__ = ["Base", "FindingRow", "PolicyRuleRow", "PolicySnapshotRow", "ScanRow", "SchemaInfoRow"]
