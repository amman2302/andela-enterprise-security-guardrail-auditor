"""SQLAlchemy repositories on isolated in-memory SQLite: persistence, relationships,
filtering, trends, policy snapshots, rollback and error behaviour."""

from __future__ import annotations

import dataclasses
from datetime import timedelta

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from auditor.adapters.persistence import check_schema, create_db_engine, init_schema
from auditor.adapters.persistence.database import sqlite_foreign_keys_enabled
from auditor.adapters.persistence.models import FindingRow, PolicyRuleRow, ScanRow, SchemaInfoRow
from auditor.application.query_service import QueryService
from auditor.bootstrap.container import load_policy
from auditor.domain.errors import RepositoryError, ScanNotFoundError
from auditor.domain.scan import Scan
from auditor.domain.value_objects import ScanStatus, Severity
from auditor.ports.outbound.repositories import FindingFilter, ScanFilter

from .conftest import MEMORY_URL, NOW

TF_BAD, TF_GOOD = "terraform/insecure.tf", "terraform/secure.tf"
CFN_BAD, CFN_GOOD = "cloudformation/insecure.yaml", "cloudformation/secure.yaml"


def table_count(session_factory, model) -> int:
    with session_factory() as s:
        return s.scalar(select(func.count()).select_from(model))


# --- schema --------------------------------------------------------------------------------


def test_sqlite_foreign_keys_are_enabled(engine):
    assert sqlite_foreign_keys_enabled(engine)


def test_schema_init_is_explicit_idempotent_and_checked():
    eng = create_db_engine(MEMORY_URL)
    with pytest.raises(RepositoryError, match="not initialised"):
        check_schema(eng)
    assert init_schema(eng) == init_schema(eng) == 1
    check_schema(eng)
    eng.dispose()


def test_newer_schema_version_is_refused(engine, session_factory):
    with session_factory() as s, s.begin():
        s.get(SchemaInfoRow, 1).version = 99
    with pytest.raises(RepositoryError, match="newer"):
        init_schema(engine)
    with pytest.raises(RepositoryError, match="does not match"):
        check_schema(engine)


def test_file_database_directory_is_created(tmp_path):
    db = tmp_path / "nested" / "dir" / "a.db"
    eng = create_db_engine(f"sqlite:///{db.as_posix()}")
    init_schema(eng)
    eng.dispose()
    assert db.is_file()


# --- persistence round trip ------------------------------------------------------------------


def test_scan_round_trip_preserves_everything(run_scan, uow, session_factory):
    scan = run_scan("scan_rt", TF_BAD)
    with uow() as u:
        loaded = u.scans.get("scan_rt")
    assert loaded == scan
    assert loaded.risk.gate.passed is False and loaded.risk.score == 87
    assert loaded.risk.by_rule == scan.risk.by_rule
    assert loaded.created_at.tzinfo is not None
    assert {f.source_file for f in loaded.findings} == {"terraform/insecure.tf"}
    assert loaded.findings[0].frameworks and loaded.findings[0].evidence is not None
    with session_factory() as s:
        row = s.get(ScanRow, "scan_rt")
        assert (row.risk_score, row.grade, row.gate_status, row.file_count) == (87, "F", "fail", 1)
        assert row.finding_count == 12 and row.policy_version == "iac-security-baseline@1.0.0"
        assert row.summary["severity_counts"] == {
            "critical": 2,
            "high": 7,
            "medium": 3,
            "low": 0,
            "info": 0,
        }


def test_clean_scan_persists_score_zero(run_scan, uow):
    run_scan("scan_clean", TF_GOOD, CFN_GOOD)
    with uow() as u:
        scan = u.scans.get("scan_clean")
    assert scan.findings == [] and (scan.risk.score, scan.risk.grade) == (0, "A")
    assert scan.file_count == 2 and scan.status is ScanStatus.COMPLETED


def test_unpersisted_scan_is_not_stored(run_scan, uow):
    run_scan("scan_np", TF_BAD, persist=False)
    with uow() as u:
        assert u.scans.get("scan_np") is None


def test_get_without_findings_and_missing_scan(run_scan, uow):
    run_scan("scan_h", TF_BAD)
    with uow() as u:
        assert u.scans.get("scan_h", include_findings=False).findings == []
        assert u.scans.get("nope") is None
    with pytest.raises(ScanNotFoundError):
        QueryService(uow).get_scan("nope")


def test_update_changes_status(uow):
    scan = Scan.new(scan_id="scan_u", source_name="s", triggered_by="test", now=NOW)
    with uow() as u:
        u.scans.add(scan)
        u.commit()
    scan.start(NOW)
    scan.fail(now=NOW, reason="Policy is invalid")
    with uow() as u:
        u.scans.update(scan)
        u.commit()
    with uow() as u:
        loaded = u.scans.get("scan_u")
    assert loaded.status is ScanStatus.FAILED and loaded.errors == ["Policy is invalid"]
    assert loaded.risk is None


# --- relationships ---------------------------------------------------------------------------


def test_findings_require_an_existing_scan(run_scan, uow):
    scan = run_scan("scan_src", TF_BAD, persist=False)
    with uow() as u, pytest.raises(RepositoryError, match="does not exist"):
        u.findings.add_many("scan_src", scan.findings)


def test_foreign_key_is_enforced_by_the_database(session_factory):
    with session_factory() as s, pytest.raises(IntegrityError, match="FOREIGN KEY"):
        s.execute(
            text(
                "INSERT INTO findings (id, scan_id, rule_id, rule_version, title, "
                "severity, severity_rank, provider, resource_type, resource_name, file, "
                "message, rationale, remediation, frameworks, evidence, detected_at) "
                "VALUES ('f1','missing','R','1.0.0','t','high',3,'aws','x','n','f','m',"
                "'r','r','[]','{}','2026-12-12 00:00:00')"
            )
        )


def test_deleting_a_scan_cascades_to_its_findings(run_scan, session_factory):
    run_scan("scan_a", TF_BAD)
    run_scan("scan_b", CFN_BAD)
    with session_factory() as s, s.begin():
        s.execute(text("DELETE FROM scans WHERE id = 'scan_a'"))
    with session_factory() as s:
        assert s.scalar(select(func.count()).where(FindingRow.scan_id == "scan_a")) == 0
        assert s.scalar(select(func.count()).where(FindingRow.scan_id == "scan_b")) == 12


def test_policy_snapshot_referenced_by_a_scan_cannot_be_deleted(run_scan, session_factory):
    scan = run_scan("scan_p", TF_GOOD)
    with session_factory() as s, pytest.raises(IntegrityError, match="FOREIGN KEY"):
        s.execute(text("DELETE FROM policy_snapshots WHERE digest = :d"), {"d": scan.policy_digest})


def test_orm_relationships_navigate(run_scan, session_factory):
    run_scan("scan_rel", TF_BAD)
    with session_factory() as s:
        row = s.get(ScanRow, "scan_rel")
        assert len(row.findings) == 12 and all(f.scan is row for f in row.findings)


# --- policy snapshots ---------------------------------------------------------------------


def test_policy_snapshot_is_versioned_idempotent_and_round_trips(uow, session_factory):
    policy = load_policy()
    with uow() as u:
        first = u.policies.save(policy)
        second = u.policies.save(policy)
        u.commit()
    assert first == second and first.rule_count == 12 and first.version == "1.0.0"
    assert table_count(session_factory, PolicyRuleRow) == 12
    with uow() as u:
        assert u.policies.get(policy.digest) == policy
        assert u.policies.get("0" * 64) is None
        assert [p.digest for p in u.policies.list()] == [policy.digest]


def test_changed_policy_gets_a_new_snapshot(uow):
    policy = load_policy()
    changed = dataclasses.replace(
        policy,
        digest="f" * 64,
        rules=tuple(
            dataclasses.replace(r, enabled=False) if r.rule_id == "AWS-S3-003" else r
            for r in policy.rules
        ),
    )
    with uow() as u:
        u.policies.save(policy)
        u.policies.save(changed)
        u.commit()
    with uow() as u:
        assert len(u.policies.list()) == 2
        assert not u.policies.get("f" * 64).get("AWS-S3-003").enabled


# --- filtering -------------------------------------------------------------------------------


@pytest.fixture
def two_scans(run_scan):
    run_scan("scan_tf", TF_BAD, source="tf-app")
    run_scan("scan_all", TF_BAD, CFN_BAD, TF_GOOD, source="all", at=NOW + timedelta(hours=1))


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        (FindingFilter(), 36),
        (FindingFilter(scan_id="scan_tf"), 12),
        (FindingFilter(scan_id="scan_all"), 24),
        (FindingFilter(scan_id="scan_all", min_severity=Severity.CRITICAL), 4),
        (FindingFilter(scan_id="scan_all", min_severity=Severity.HIGH), 18),
        (FindingFilter(severities=(Severity.MEDIUM,)), 9),
        (FindingFilter(severities=(Severity.LOW, Severity.INFO)), 0),
        (FindingFilter(rule_ids=("AWS-S3-001", "AWS-IAM-001")), 6),
        (FindingFilter(provider="aws"), 36),
        (FindingFilter(provider="azure"), 0),
        (FindingFilter(resource_type="aws_security_group"), 9),
        (FindingFilter(scan_id="scan_all", source_file="cloudformation/insecure.yaml"), 12),
        (
            FindingFilter(
                scan_id="scan_all", resource_type="aws_rds_instance", severities=(Severity.HIGH,)
            ),
            6,
        ),
    ],
)
def test_finding_filters(two_scans, uow, query, expected):
    with uow() as u:
        assert u.findings.count(query) == expected
        assert len(u.findings.list(dataclasses.replace(query, limit=1000))) == expected


def test_findings_are_ordered_and_paginated(two_scans, uow):
    with uow() as u:
        everything = u.findings.list(FindingFilter(scan_id="scan_all", limit=1000))
        ranks = [f.severity.rank for f in everything]
        assert ranks == sorted(ranks, reverse=True)
        page1 = u.findings.list(FindingFilter(scan_id="scan_all", limit=10))
        page3 = u.findings.list(FindingFilter(scan_id="scan_all", limit=10, offset=20))
    assert page1 == everything[:10] and page3 == everything[20:]


def test_invalid_pagination_is_rejected():
    with pytest.raises(ValueError):
        FindingFilter(limit=0)
    with pytest.raises(ValueError):
        ScanFilter(limit=5000)
    with pytest.raises(ValueError):
        ScanFilter(offset=-1)


def test_scan_listing_filters_and_order(two_scans, uow):
    with uow() as u:
        assert [s.scan_id for s in u.scans.list()] == ["scan_all", "scan_tf"]
        assert [s.scan_id for s in u.scans.list(ScanFilter(source_name="tf-app"))] == ["scan_tf"]
        assert u.scans.count(ScanFilter(status=ScanStatus.FAILED)) == 0
        assert u.scans.count() == 2
        assert [s.scan_id for s in u.scans.list(ScanFilter(limit=1, offset=1))] == ["scan_tf"]
        assert all(s.findings == [] for s in u.scans.list())


def test_query_service_findings_for_unknown_scan(uow):
    with pytest.raises(ScanNotFoundError):
        QueryService(uow).list_findings(FindingFilter(scan_id="nope"))


# --- trends ----------------------------------------------------------------------------------


def test_trends_oldest_first_completed_only_and_limited(run_scan, uow):
    plan = [
        ("t1", TF_BAD, "a", 0),
        ("t2", CFN_BAD, "b", 1),
        ("t3", TF_GOOD, "a", 2),
        ("t4", CFN_GOOD, "b", 3),
    ]
    for scan_id, path, source, day in plan:
        run_scan(scan_id, path, source=source, at=NOW + timedelta(days=day))
    pending = Scan.new(
        scan_id="t5", source_name="a", triggered_by="test", now=NOW + timedelta(days=9)
    )
    with uow() as u:
        u.scans.add(pending)
        u.commit()
    q = QueryService(uow)
    points = q.trends()
    assert [p.scan_id for p in points] == ["t1", "t2", "t3", "t4"]
    assert [p.risk_score for p in points] == [87, 87, 0, 0]
    assert [p.gate_passed for p in points] == [False, False, True, True]
    assert points[0].severity_counts[Severity.CRITICAL] == 2
    assert [p.scan_id for p in q.trends(source_name="a")] == ["t1", "t3"]
    assert [p.scan_id for p in q.trends(limit=2)] == ["t3", "t4"]
    with pytest.raises(ValueError):
        q.trends(limit=0)


# --- rollback and errors ---------------------------------------------------------------------


def test_exception_inside_unit_of_work_rolls_back(uow, session_factory):
    scan = Scan.new(scan_id="scan_rb", source_name="s", triggered_by="test", now=NOW)
    with pytest.raises(RuntimeError), uow() as u:
        u.scans.add(scan)
        raise RuntimeError("boom")
    assert table_count(session_factory, ScanRow) == 0


def test_leaving_without_commit_discards_changes(uow, session_factory):
    with uow() as u:
        u.scans.add(Scan.new(scan_id="scan_nc", source_name="s", triggered_by="test", now=NOW))
    assert table_count(session_factory, ScanRow) == 0


def test_explicit_rollback(uow, session_factory):
    with uow() as u:
        u.scans.add(Scan.new(scan_id="scan_er", source_name="s", triggered_by="test", now=NOW))
        u.rollback()
        u.commit()
    assert table_count(session_factory, ScanRow) == 0


def test_duplicate_scan_id_fails_safely_and_atomically(run_scan, session_factory):
    run_scan("scan_dup", TF_BAD)
    with pytest.raises(RepositoryError) as exc:
        run_scan("scan_dup", CFN_BAD)
    message = str(exc.value)
    assert "already exists" in message
    for leak in ("INSERT", "sqlite3", "SELECT", "Traceback"):
        assert leak not in message
    assert table_count(session_factory, ScanRow) == 1
    assert table_count(session_factory, FindingRow) == 12  # the second scan left nothing


def test_failed_add_many_rolls_back_the_whole_transaction(run_scan, uow, session_factory):
    good = run_scan("scan_x", TF_BAD, persist=False)
    other = run_scan("scan_y", CFN_BAD, persist=False)
    with uow() as u:
        u.policies.save(load_policy())
        u.scans.add(good)
        with pytest.raises(RepositoryError, match="belong"):
            u.findings.add_many("scan_x", [*good.findings, *other.findings])
    assert table_count(session_factory, ScanRow) == 0
    assert table_count(session_factory, FindingRow) == 0
    assert table_count(session_factory, PolicyRuleRow) == 0


def test_constraint_violation_is_translated(uow, run_scan):
    scan = run_scan("scan_c", TF_BAD, persist=False)
    with uow() as u:
        u.policies.save(load_policy())
        u.scans.add(scan)
        u.findings.add_many("scan_c", scan.findings)
        with pytest.raises(RepositoryError, match="constraint"):
            u.findings.add_many("scan_c", scan.findings[:1])  # duplicate primary key


def test_unit_of_work_outside_with_block_is_an_error(uow):
    with pytest.raises(RuntimeError):
        uow().commit()


def test_database_errors_become_repository_errors(uow, engine):
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE findings")
    with uow() as u, pytest.raises(RepositoryError, match="unavailable or returned an error"):
        u.findings.count()
