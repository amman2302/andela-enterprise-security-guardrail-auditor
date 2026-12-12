# ADR-0002: SQLAlchemy 2.x with SQLite default, PostgreSQL-ready

Status: Accepted (revised for prompt 6) · Date: 2026-12-12

## Context
The challenge requires a free database with zero setup, while an enterprise path needs a
server database with concurrency and managed backups. The use cases must not depend on the ORM.

## Decision
- SQLAlchemy 2.x typed models inside `auditor/adapters/persistence`, behind the ports in
  `auditor/ports/outbound/repositories.py`: `ScanRepository`, `FindingsRepository`,
  `PolicySnapshotRepository`, grouped by a `UnitOfWork` (one transaction; rollback unless
  committed). The application layer imports only these protocols (tested).
- `DATABASE_URL` (alias `AUDITOR_DATABASE_URL`) defaults to `sqlite:///./auditor.db`;
  `postgresql+psycopg://` works unchanged. Portable column types only (JSON, not JSONB).
- SQLite: `PRAGMA foreign_keys=ON` on every connection (event listener); in-memory URLs share
  one connection (`StaticPool`) so tests get an isolated, consistent database.
- Tables: `schema_info`, `policy_snapshots` + `policy_rules` (versioned copy of every rule,
  keyed by policy digest), `scans` (FK to the snapshot, `ON DELETE RESTRICT`), `findings`
  (FK to the scan, `ON DELETE CASCADE`). Datetimes are stored and returned as UTC.
- **Schema initialisation is explicit**, never an import side effect: `scripts/init_db.py`
  (or the seed command) calls `init_schema()`, which is idempotent and records
  `SCHEMA_VERSION` in `schema_info`. Application start-up calls `check_schema()` and refuses an
  uninitialised or newer database with a clear message.
- **Migrations:** any change to existing tables bumps `SCHEMA_VERSION`. Alembic will be added
  with the version-1 schema as its baseline revision before the first such change or any shared
  deployment.
- Storage failures surface as domain `RepositoryError` with safe messages (no SQL or driver
  details).

## Consequences
+ One-file DB, trivially reset; same code on PostgreSQL; repositories are unit-tested on
  in-memory SQLite.
+ Every scan is traceable to the exact rule set that produced it.
- SQLite is single-writer; fine for MVP volumes, not for concurrent multi-tenant load.
- Until Alembic is introduced, an incompatible schema change needs a fresh database.

## Alternatives
Raw `sqlite3` (no PostgreSQL path), TinyDB/JSON files (no query power), PostgreSQL only (setup
cost), Alembic from day one (extra tooling before the schema has stabilised).
