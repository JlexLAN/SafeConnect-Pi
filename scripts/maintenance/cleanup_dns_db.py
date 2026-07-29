#!/usr/bin/env python3
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta

BASE_DIR = Path(__file__).resolve().parents[2]
DB_PATH = BASE_DIR / "data" / "dns_logs.db"

RETENTION_DAYS = 7

def parse_syslog_timestamp(ts: str):
    try:
        year = datetime.now().year
        return datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")
    except Exception:
        return None

def main():
    cutoff = datetime.now() - timedelta(days=RETENTION_DAYS)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    rows = conn.execute("SELECT id, timestamp FROM dns_events").fetchall()

    delete_ids = []
    for row in rows:
        parsed = parse_syslog_timestamp(row["timestamp"])
        if parsed and parsed < cutoff:
            delete_ids.append((row["id"],))

    if delete_ids:
        conn.executemany("DELETE FROM dns_events WHERE id = ?", delete_ids)
        conn.commit()

    conn.execute("VACUUM")
    conn.close()

    print(f"DNS DB cleanup complete. Deleted {len(delete_ids)} event(s). Retention: {RETENTION_DAYS} days.")

if __name__ == "__main__":
    main()
