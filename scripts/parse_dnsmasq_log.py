#!/usr/bin/env python3
"""
Parse the dnsmasq query log into the SafeConnect-Pi SQLite database.

Each DNS query becomes one dns_events row: when it happened, which device
asked, the domain, and whether it was allowed, blocked or (in monitoring mode)
would have been blocked.

dnsmasq should run with `log-queries=extra`. Every log line then carries the
query's serial number, so answers are matched to the exact query that caused
them, even when several devices ask for the same domain at once. Logs without
serial numbers are still supported, using a best-effort match by domain.

The parser remembers where it stopped (byte offset and file inode) and any
queries still waiting for an answer, so it can run every minute and survives
log rotation.
"""
from __future__ import annotations

import hashlib
import os
import re
import sys
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.common import (  # noqa: E402
    DATA_DIR,
    DB_PATH,
    connect_db,
    init_db,
    load_system_mode,
    read_json,
    syslog_to_datetime,
    to_iso,
    write_json_atomic,
)

LOG_PATH = Path(os.environ.get("SAFECONNECT_DNSMASQ_LOG", "/var/log/dnsmasq.log"))
ACTIVE_BLOCKED_DOMAINS_PATH = DATA_DIR / "active_blocked_domains.json"
PARSER_STATE_PATH = DATA_DIR / "parser_state.json"

# Queries with no answer after this long are dropped from the pending list.
PENDING_MAX_AGE = timedelta(minutes=10)

BLOCKED_RESPONSES = {"0.0.0.0", "::"}

PREFIX = r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+dnsmasq\[\d+\]:\s+"
SERIAL = r"(?:(?P<serial>\d+)\s+(?P<src>\S+)/\d+\s+)?"

QUERY_RE = re.compile(
    PREFIX + SERIAL + r"query\[(?P<qtype>[A-Za-z0-9]+)\]\s+(?P<domain>\S+)\s+from\s+(?P<client>\S+)"
)
ANSWER_RE = re.compile(
    PREFIX + SERIAL
    + r"(?P<kind>reply|cached|cached-stale|config|/\S+)\s+(?P<domain>\S+)\s+is\s+(?P<response>.+?)\s*$"
)

# --- Fallback classification when a domain is not in the saved blocklist metadata
CATEGORY_RULES = {
    "adult": ["porn", "xxx", "xvideos", "xnxx", "redtube", "youporn", "pornhub", "xhamster"],
    "gambling": ["casino", "poker", "gambling", "sportsbook"],
    "malware": ["phish", "malware", "trojan", "ransom", "botnet"],
}

CATEGORY_REASONS = {
    "adult": "This domain is blocked because it appears in an adult-content protection list.",
    "gambling": "This domain is blocked because it appears in a gambling protection list.",
    "piracy": "This domain is blocked because it appears in an anti-piracy protection list.",
    "threat": "This domain is blocked because it appears in a threat intelligence feed.",
    "scam": "This domain is blocked because it appears in a fake and scam domain protection list.",
    "malware": "This domain is associated with malicious activity and is blocked by the active SafeConnect protection policy.",
    "url shortener": "This domain is blocked because it appears in a URL shortener protection list.",
    "social media": "This domain is blocked because it appears in a social media protection list.",
    "abused tld": "This domain is blocked because it appears in an abused TLD protection list.",
    "general": "This domain is blocked because it appears in the general SafeConnect protection list.",
}

DEFAULT_BLOCK_SOURCE = "SafeConnect protection list"


@dataclass
class PendingQuery:
    ts: str
    client: str
    qtype: str
    domain: str

    def to_list(self):
        return [self.ts, self.client, self.qtype, self.domain]


# ---------------------------------------------------------------------------
# Blocklist metadata
# ---------------------------------------------------------------------------

class BlockIndex:
    """Looks up a domain (or any parent domain) in the active blocklist."""

    def __init__(self, domains: dict, whitelist=None):
        self.domains = domains or {}
        self.whitelist = set(whitelist or [])

    @classmethod
    def load(cls, path: Path = ACTIVE_BLOCKED_DOMAINS_PATH) -> "BlockIndex":
        data = read_json(path, default={})
        if not isinstance(data, dict):
            return cls({})
        domains = data.get("domains", {})
        return cls(domains if isinstance(domains, dict) else {}, data.get("whitelist", []))

    def _parents(self, domain: str):
        parts = domain.lower().strip().rstrip(".").split(".")
        for i in range(len(parts) - 1):
            yield ".".join(parts[i:])

    def is_whitelisted(self, domain: str) -> bool:
        return any(p in self.whitelist for p in self._parents(domain))

    def find(self, domain: str):
        """Return metadata if domain or a parent domain is blocked (and not whitelisted)."""
        if self.is_whitelisted(domain):
            return None
        for parent in self._parents(domain):
            metadata = self.domains.get(parent)
            if metadata:
                return metadata
        return None


def classify_block(domain: str, index: BlockIndex):
    """Return (category, reason, source) for a blocked domain."""
    metadata = index.find(domain)
    if metadata:
        category = metadata.get("category", "general")
        return (
            category,
            CATEGORY_REASONS.get(category, CATEGORY_REASONS["general"]),
            metadata.get("source", DEFAULT_BLOCK_SOURCE),
        )

    d = domain.lower()
    for category, keywords in CATEGORY_RULES.items():
        if any(kw in d for kw in keywords):
            return category, CATEGORY_REASONS[category], DEFAULT_BLOCK_SOURCE

    return "general", CATEGORY_REASONS["general"], DEFAULT_BLOCK_SOURCE


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

def load_parser_state() -> dict:
    data = read_json(PARSER_STATE_PATH, default={})
    return data if isinstance(data, dict) else {}


def save_parser_state(state: dict) -> None:
    write_json_atomic(PARSER_STATE_PATH, state)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

class LogParser:
    """
    Turns dnsmasq log lines into events. Feed lines with feed(); completed
    events are collected in self.events.
    """

    def __init__(self, mode: str, index: BlockIndex, now: datetime | None = None, pending: dict | None = None):
        self.mode = mode
        self.index = index
        self.now = now or datetime.now()
        self.events: list[tuple] = []

        pending = pending or {}
        # Logs with serial numbers: serial -> PendingQuery
        self.by_serial: dict[str, PendingQuery] = {
            k: PendingQuery(*v) for k, v in pending.get("by_serial", {}).items()
        }
        # Logs without serial numbers: domain -> queue of PendingQuery
        self.by_domain: dict[str, deque] = defaultdict(deque)
        for domain, items in pending.get("by_domain", {}).items():
            self.by_domain[domain].extend(PendingQuery(*v) for v in items)

        # In serial-less logs one query can have several answer lines
        # (several A records). They arrive together, so remember the last one.
        self._last_answer_domain = None

    def _timestamp(self, raw_ts: str) -> str | None:
        parsed = syslog_to_datetime(raw_ts, now=self.now)
        return to_iso(parsed) if parsed else None

    def feed(self, line: str, key: str) -> None:
        line = line.strip()
        if not line:
            return

        m = QUERY_RE.match(line)
        if m:
            self._last_answer_domain = None
            ts = self._timestamp(m.group("ts"))
            if ts is None:
                return
            query = PendingQuery(ts, m.group("client"), m.group("qtype").upper(), m.group("domain").rstrip(".").lower())
            serial = m.group("serial")
            if serial:
                self.by_serial[serial] = query
            else:
                self.by_domain[query.domain].append(query)
            return

        m = ANSWER_RE.match(line)
        if not m:
            # forwarded, validation, DHCP and other lines are not events
            if " forwarded " not in line:
                self._last_answer_domain = None
            return

        domain = m.group("domain").rstrip(".").lower()
        response = m.group("response").strip()
        serial = m.group("serial")

        if serial:
            query = self.by_serial.pop(serial, None)
            if query is None:
                return  # extra answer line (several records) or a CNAME target
        else:
            if self._last_answer_domain == domain:
                return  # another record for a query already recorded
            queue = self.by_domain.get(domain)
            if not queue:
                return
            query = queue.popleft()
            if not queue:
                del self.by_domain[domain]
            self._last_answer_domain = domain

        self._record(query, response, key)

    def _record(self, query: PendingQuery, response: str, key: str) -> None:
        if response in BLOCKED_RESPONSES:
            action = "blocked"
        elif self.mode == "monitoring" and self.index.find(query.domain):
            action = "would_block"
        else:
            action = "allowed"

        category = reason = source = None
        if action in {"blocked", "would_block"}:
            category, reason, source = classify_block(query.domain, self.index)

        event_key = hashlib.sha256(key.encode("utf-8")).hexdigest()
        self.events.append((
            query.ts, query.client, query.qtype, query.domain, action,
            response, event_key, category, reason, source,
        ))

    def pending_state(self) -> dict:
        """Pending queries to carry over to the next run (old ones are dropped)."""
        cutoff = to_iso(self.now - PENDING_MAX_AGE)
        by_serial = {k: q.to_list() for k, q in self.by_serial.items() if q.ts >= cutoff}
        by_domain = {}
        for domain, queue in self.by_domain.items():
            items = [q.to_list() for q in queue if q.ts >= cutoff]
            if items:
                by_domain[domain] = items
        return {"by_serial": by_serial, "by_domain": by_domain}


INSERT_SQL = """
    INSERT OR IGNORE INTO dns_events
    (timestamp, client_ip, query_type, domain, action, response_ip,
     event_key, block_category, block_reason, block_source)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def _offset_after_lines(log_path: Path, line_count: int) -> int:
    """Byte offset just after the first line_count lines (0 if the file is shorter)."""
    with log_path.open("rb") as f:
        for _ in range(line_count):
            if not f.readline():
                return 0
        return f.tell()


def main(log_path: Path = LOG_PATH, db_path: Path = DB_PATH) -> int:
    log_path = Path(log_path)
    if not log_path.exists():
        print("Log file not found:", log_path)
        return 1

    stat = log_path.stat()
    state = load_parser_state()
    offset = int(state.get("offset", 0) or 0)

    # Upgrade from the older line-number state so existing lines are not re-imported.
    if "last_line" in state and "inode" not in state:
        offset = _offset_after_lines(log_path, int(state.get("last_line", 0) or 0))
        state["inode"] = stat.st_ino

    # A new inode, or a file smaller than where we stopped, means the log was rotated.
    if state.get("inode") != stat.st_ino or stat.st_size < offset:
        if state:
            print("[*] Log rotated or truncated; starting from the beginning.")
        offset = 0

    parser = LogParser(load_system_mode(), BlockIndex.load(), pending=state.get("pending"))

    with log_path.open("rb") as f:
        f.seek(offset)
        while True:
            line_start = f.tell()
            raw = f.readline()
            if not raw:
                break
            if not raw.endswith(b"\n"):
                break  # partial line still being written; read it next time
            line = raw.decode("utf-8", errors="replace")
            parser.feed(line, f"{stat.st_ino}|{line_start}|{line.strip()}")
            offset = f.tell()

    conn = connect_db(db_path)
    try:
        init_db(conn)
        before = conn.total_changes
        conn.executemany(INSERT_SQL, parser.events)
        conn.commit()
        inserted = conn.total_changes - before
    finally:
        conn.close()

    save_parser_state({
        "inode": stat.st_ino,
        "offset": offset,
        "pending": parser.pending_state(),
    })

    print(f"[+] Parsed {len(parser.events)} events, inserted {inserted} into {db_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
