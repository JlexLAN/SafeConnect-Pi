#!/usr/bin/env python3
import re
import sqlite3
from pathlib import Path

LOG_PATH = Path("/var/log/dnsmasq.log")
DB_PATH = Path.home() / "safeconnect-pi" / "dns_logs.db"

# Example log lines:
# Feb 13 11:22:41 dnsmasq[1522]: query[A] google.com from 192.168.220.134
# Feb 13 11:22:41 dnsmasq[1522]: reply google.com is 216.58.215.142
# Feb 13 11:22:41 dnsmasq[1522]: forwarded google.com to 8.8.8.8

QUERY_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+dnsmasq\[\d+\]:\s+query\[(?P<qtype>[A-Z]+)\]\s+(?P<domain>\S+)\s+from\s+(?P<client>\d+\.\d+\.\d+\.\d+)"
)
REPLY_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+dnsmasq\[\d+\]:\s+reply\s+(?P<domain>\S+)\s+is\s+(?P<response>\S+)"
)
CONFIG_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+dnsmasq\[\d+\]:\s+config\s+(?P<domain>\S+)\s+is\s+(?P<answer>\S+)"
)

def init_db(conn: sqlite3.Connection) -> None:
    # Table created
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

def main() -> None:
    if not LOG_PATH.exists():
        raise SystemExit(f"Log file not found: {LOG_PATH}")

    conn = sqlite3.connect(DB_PATH)
    init_db(conn)

    # Keep last seen query per domain so we can pair with a reply.
    last_query = {}  # domain -> (timestamp, client_ip, query_type)

    inserted = 0
    with LOG_PATH.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()

            m_q = QUERY_RE.match(line)
            if m_q:
                ts = m_q.group("ts")
                qtype = m_q.group("qtype")
                domain = m_q.group("domain").rstrip(".")
                client = m_q.group("client")
                last_query[domain] = (ts, client, qtype)
                continue

            m_r = REPLY_RE.match(line)
            if m_r:
                ts = m_r.group("ts")
                domain = m_r.group("domain").rstrip(".")
                response = m_r.group("response")

                if domain not in last_query:
                    # If we don't have the query line (log rotation / ordering), skip.
                    continue

                q_ts, client, qtype = last_query[domain]

                # Classify action using our current blocking strategy
                action = "blocked" if response == "0.0.0.0" else "allowed"

                conn.execute(
                    """
                    INSERT INTO dns_events (timestamp, client_ip, query_type, domain, action, response_ip)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (q_ts, client, qtype, domain, action, response),
                )
                inserted += 1
            
            m_c = CONFIG_RE.match(line)
            if m_c:
                ts = m_c.group("ts")
                domain = m_c.group("domain").rstrip(".")
                response = m_c.group("response")
                if domain not in last_query:
                    continue

                q_ts, client, qtype = last_query[domain]
                action = "blocked" if response == "0.0.0.0" else "allowed"

                conn.execute(
                    """
                    INSERT INTO dns_events (timestamp, client_ip, query_type, domain, action, answer_ip)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (q_ts, client, qtype, domain, action, response),
                )
                inserted += 1

    conn.commit()
    conn.close()

    print(f"Inserted {inserted} events into {DB_PATH}")

if __name__ == "__main__":
    main()


