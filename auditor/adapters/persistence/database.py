"""Engine factory and explicit schema initialisation.

Nothing here runs at import time. The composition root calls ``create_db_engine(url)``; the
schema is created only by an explicit ``init_schema(engine)`` (``python scripts/init_db.py``,
the seed command, or test fixtures). ``check_schema`` lets the API refuse to start against
an uninitialised or newer database instead of failing on the first query.

Migration approach (MVP): the schema is versioned by ``SCHEMA_VERSION`` stored in the
``schema_info`` table. ``init_schema`` is idempotent (creates missing tables only). Any
change to existing tables must bump ``SCHEMA_VERSION``; before the first such change,
Alembic will be introduced with this schema as its baseline revision (docs/ADR/0002).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event, select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from auditor.adapters.persistence.models import Base, SchemaInfoRow
from auditor.domain.errors import RepositoryError

SCHEMA_VERSION = 1
DEFAULT_DATABASE_URL = "sqlite:///./auditor.db"


def _sqlite_pragmas(dbapi_connection: Any, _record: Any) -> None:
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


def create_db_engine(url: str = DEFAULT_DATABASE_URL, *, echo: bool = False) -> Engine:
    """Create an engine. SQLite gets ``PRAGMA foreign_keys=ON`` on every connection;
    in-memory SQLite uses one shared connection so all sessions see the same database."""
    parsed = make_url(url)
    kwargs: dict[str, Any] = {"echo": echo, "future": True}
    is_sqlite = parsed.get_backend_name() == "sqlite"
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False}
        database = parsed.database or ""
        if database in ("", ":memory:") or database.startswith("file::memory:"):
            kwargs["poolclass"] = StaticPool
        else:
            Path(database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
    else:
        kwargs["pool_pre_ping"] = True
    engine = create_engine(url, **kwargs)
    if is_sqlite:
        event.listen(engine, "connect", _sqlite_pragmas)
    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def init_schema(engine: Engine) -> int:
    """Create missing tables and record the schema version. Idempotent. Returns the version."""
    try:
        Base.metadata.create_all(engine)
        with Session(engine) as session, session.begin():
            row = session.get(SchemaInfoRow, 1)
            if row is None:
                session.add(SchemaInfoRow(id=1, version=SCHEMA_VERSION))
            elif row.version > SCHEMA_VERSION:
                raise RepositoryError(
                    f"Database schema version {row.version} is newer than this application "
                    f"supports ({SCHEMA_VERSION}). Upgrade the application."
                )
    except SQLAlchemyError:
        raise RepositoryError("Could not initialise the database schema.") from None
    return SCHEMA_VERSION


def check_schema(engine: Engine) -> None:
    """Raise ``RepositoryError`` unless the schema exists at the expected version."""
    try:
        with Session(engine) as session:
            version = session.execute(
                select(SchemaInfoRow.version).where(SchemaInfoRow.id == 1)
            ).scalar_one_or_none()
    except SQLAlchemyError:
        version = None
    if version is None:
        raise RepositoryError("Database schema is not initialised. Run: python scripts/init_db.py")
    if version != SCHEMA_VERSION:
        raise RepositoryError(
            f"Database schema version {version} does not match the expected version "
            f"{SCHEMA_VERSION}."
        )


def sqlite_foreign_keys_enabled(engine: Engine) -> bool:
    """Diagnostic used by tests and health checks."""
    with engine.connect() as conn:
        return bool(conn.exec_driver_sql("PRAGMA foreign_keys").scalar())
