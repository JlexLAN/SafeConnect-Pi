#!/usr/bin/env python3
"""Delete DNS events older than the retention period and compact the database."""
import sys
from datetime import datetime, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.common import DB_PATH, connect_db, init_db, to_iso  # noqa: E402

RETENTION_DAYS = 7


def main(db_path=DB_PATH, retention_days: int = RETENTION_DAYS) -> int:
    cutoff = to_iso(datetime.now() - timedelta(days=retention_days))

    conn = connect_db(db_path)
    try:
        init_db(conn)  # also converts any old-style timestamps to ISO format
        deleted = conn.execute("DELETE FROM dns_events WHERE timestamp < ?", (cutoff,)).rowcount
        conn.commit()
        conn.execute("VACUUM")
    finally:
        conn.close()

    print(f"DNS DB cleanup complete. Deleted {deleted} event(s). Retention: {retention_days} days.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
