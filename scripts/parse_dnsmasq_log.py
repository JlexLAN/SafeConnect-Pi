#!/usr/bin/env python3
import re
import sqlite3
from pathlib import Path

LOG_PATH = Path("/var/log/dnsmasq.log")
DB_PATH = Path("/var/lib/safeconnect/dns_logs.db")

# Notes:
# - dnsmasq log lines are pretty consistent, so we can pull fields out with regex.
# - I only handle the lines I need for the project: query, reply and config.
# - forwarded/cached/etc. are ignored for now.
#
# Example lines seen on my VM:
# Feb 13 11:22:41 dnsmasq[1522]: query[A] google.com from 192.168.220.134
# Feb 13 11:22:41 dnsmasq[1522]: reply google.com is 216.58.215.142
# Feb 13 11:22:41 dnsmasq[1522]: config example.com is 0.0.0.0
#
# I tested the regex patterns against a handful of sample lines from my VM logs
# to make sure the capture groups were correct. I kept them fairly direct (one per
# line type) so they’re easy to understand.

QUERY_RE_TEXT = (
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+"
    r"dnsmasq\[\d+\]:\s+"
    r"query\[(?P<qtype>[A-Z]+)\]\s+"
    r"(?P<domain>\S+)\s+from\s+"
    r"(?P<client>\d+\.\d+\.\d+\.\d+)"
)

REPLY_RE_TEXT = (
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+"
    r"dnsmasq\[\d+\]:\s+"
    r"reply\s+(?P<domain>\S+)\s+is\s+(?P<response>\S+)"
)

CONFIG_RE_TEXT = (
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+"
    r"dnsmasq\[\d+\]:\s+"
    r"config\s+(?P<domain>\S+)\s+is\s+(?P<response>\S+)"
)

QUERY_RE = re.compile(QUERY_RE_TEXT)
REPLY_RE = re.compile(REPLY_RE_TEXT)
CONFIG_RE = re.compile(CONFIG_RE_TEXT)


def init_db(conn):
    # Create the table if it doesn’t exist.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS dns_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            query_type TEXT NOT NULL,
            domain TEXT NOT NULL,
            action TEXT NOT NULL,
            response_ip TEXT
        );
        """
    )
    conn.commit()


def insert_event(conn, q_ts, client, qtype, domain, response):
    """
    Insert a single DNS event row.
    Action is derived from the response (0.0.0.0 => blocked, otherwise allowed).
    """
    action = "blocked" if response == "0.0.0.0" else "allowed"
    conn.execute(
        """
        INSERT INTO dns_events (timestamp, client_ip, query_type, domain, action, response_ip)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (q_ts, client, qtype, domain, action, response),
    )
    return action


def main():
    if not LOG_PATH.exists():
        raise SystemExit(f"Log file not found: {LOG_PATH}")

    try:
        conn = sqlite3.connect(DB_PATH)
    except sqlite3.Error as e:
        raise SystemExit(f"Could not open database {DB_PATH}: {e}")

    init_db(conn)

    # Keep last seen query per domain so a later reply/config line can be attached to it.
    # (Simple approach: good enough for a PoC on a home network.)
    last_query = {}  # domain -> (timestamp, client_ip, query_type)

    inserted = 0
    skipped = 0

    with LOG_PATH.open("r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                continue

            m_q = QUERY_RE.match(line)
            if m_q:
                
                ts = m_q.group("ts")
                qtype = m_q.group("qtype")
                domain = m_q.group("domain").rstrip(".")
                client = m_q.group("client")

                last_query[domain] = (ts, client, qtype)
                continue

            # reply and config lines both contain: "<domain> is <ip>"
            m_r = REPLY_RE.match(line)
            if m_r:

                domain = m_r.group("domain").rstrip(".")
                response = m_r.group("response")

                if domain not in last_query:
                    skipped += 1
                    continue

                q_ts, client, qtype = last_query[domain]
                insert_event(conn, q_ts, client, qtype, domain, response)
                inserted += 1
                continue

            m_c = CONFIG_RE.match(line)
            if m_c:

                domain = m_c.group("domain").rstrip(".")
                response = m_c.group("response")

                if domain not in last_query:
                    skipped += 1
                    continue

                q_ts, client, qtype = last_query[domain]
                insert_event(conn, q_ts, client, qtype, domain, response)
                inserted += 1
                continue

            # Everything else is ignored (forwarded/cached/etc.)
            skipped += 1

    conn.commit()
    conn.close()

    print(f"Inserted {inserted} events into {DB_PATH} (skipped {skipped} lines)")


if __name__ == "__main__":
    main()

