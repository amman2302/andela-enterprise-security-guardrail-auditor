"""Create or verify the database schema explicitly (no import-time side effects).

Usage: python scripts/init_db.py [--database-url URL]
Idempotent: creates missing tables and records the schema version in ``schema_info``.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from auditor.adapters.persistence import SCHEMA_VERSION  # noqa: E402
from auditor.bootstrap.container import build_engine  # noqa: E402
from auditor.bootstrap.settings import load_settings  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--database-url", help="Overrides DATABASE_URL for this run.")
    args = parser.parse_args()
    settings = load_settings(**({"DATABASE_URL": args.database_url} if args.database_url else {}))
    engine = build_engine(settings, initialise=True)
    engine.dispose()
    print(f"Schema version {SCHEMA_VERSION} ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
