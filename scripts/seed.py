"""Seed the database by scanning the shipped samples (via the use case, not raw SQL).

Usage: python scripts/seed.py [--database-url URL]
Creates the schema if needed (explicitly), then stores 7 scans spread over the last 7 days.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from auditor.bootstrap.seed import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
