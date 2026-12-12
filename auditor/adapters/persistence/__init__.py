"""SQLAlchemy 2.x persistence adapters (SQLite default, PostgreSQL-ready)."""

from auditor.adapters.persistence.database import (
    DEFAULT_DATABASE_URL,
    SCHEMA_VERSION,
    check_schema,
    create_db_engine,
    init_schema,
    make_session_factory,
)
from auditor.adapters.persistence.sqlalchemy_repositories import (
    SqlAlchemyUnitOfWork,
    unit_of_work_factory,
)

__all__ = [
    "DEFAULT_DATABASE_URL",
    "SCHEMA_VERSION",
    "SqlAlchemyUnitOfWork",
    "check_schema",
    "create_db_engine",
    "init_schema",
    "make_session_factory",
    "unit_of_work_factory",
]
