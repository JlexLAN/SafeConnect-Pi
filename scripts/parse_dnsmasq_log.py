#!/usr/bin/env python3
import hashlib
import re
import sqlite3
import json
from pathlib import Path
from collections import defaultdict, deque

BASE_DIR = Path(__file__).resolve().parent.parent

LOG_PATH = Path("/var/log/dnsmasq.log")
DB_PATH = BASE_DIR / "data" / "dns_logs.db"

ACTIVE_BLOCKED_DOMAINS_PATH = BASE_DIR / "data" / "active_blocked_domains.json"
SYSTEM_MODE_PATH = BASE_DIR / "data" / "system_mode.json"
PARSER_STATE_PATH = BASE_DIR / "data" / "parser_state.json"
DEFAULT_SYSTEM_MODE = "filtering"



# Notes:
# Only handling query/reply/config for now (enough for the PoC).
# Other dnsmasq lines (forwarded/cached/etc.) are ignored.
# Regex patterns were tested with a few real lines using regex101.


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

# --- Intel / Explainability
CATEGORY_RULES = {
    "adult": [
        "adult", "porn", "xxx", "sex",
        "xvideos", "xnxx", "redtube", "youporn", "tube8",
        "pornhub", "spankbang", "xhamster"
    ],
    "gambling": [
        "bet", "casino", "poker", "gambling", "sportsbook"
    ],
    "malware": [
        "phish", "malware", "exploit", "trojan", "ransom", "botnet"
    ],
    "phishing": [
        "-login", "verify-identity", "suspended-notice",
        "secure-login-gateway", "wallet-connect", "login-portal",
        "account-recovery", "password-reset"
    ],
    "social media": [
        "facebook", "instagram", "messenger", "m.facebook",
        "twitter", "tiktok", "reddit", "linkedin", "snapchat",
        "whatsapp", "discord", "pinterest", "tumblr"
    ],
    "ads/tracking": [
        "utm_", "gclid", "fbclid", "affid", "msclkid",
        ".ads.", "/ads/", "ads.", "adserver", "adclick",
        "marketing", "adservice", "tracker", "telemetry", "analytics"
    ]
}

DEFAULT_BLOCK_CATEGORY = "general"
DEFAULT_BLOCK_REASON = "This domain is blocked by the active SafeConnect protection policy."
ACTIVE_BLOCK_SOURCE = "SafeConnect protection list"

CATEGORY_EXPLANATIONS = {
    "adult": "This domain is associated with adult content and is blocked by the active SafeConnect protection policy.",
    "malware": "This domain is associated with malicious activity and is blocked by the active SafeConnect protection policy.",
    "phishing": "This domain may be associated with phishing activity and is blocked by the active SafeConnect protection policy.",
    "gambling": "This domain is related to gambling services and is blocked by the active SafeConnect protection policy.",
    "social media": "This domain is associated with social media and is blocked by the active SafeConnect protection policy.",
    "ads/tracking": "This domain is associated with advertising or tracking and is blocked by the active SafeConnect protection policy."
}

def load_parser_state() -> int:
    """Return the last processed log line number."""
    if not PARSER_STATE_PATH.exists():
        return 0

    try:
        with PARSER_STATE_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return int(data.get("last_line", 0))
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return 0
    
def save_parser_state(last_line: int) -> None:
    """Persist the last processed log line number."""
    PARSER_STATE_PATH.parent.mkdir(parents=True, exist_ok=True)

    with PARSER_STATE_PATH.open("w", encoding="utf-8") as f:
        json.dump({"last_line": last_line}, f, indent=2)

def load_system_mode():
    if not SYSTEM_MODE_PATH.exists():
        return DEFAULT_SYSTEM_MODE

    try:
        with SYSTEM_MODE_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("mode", DEFAULT_SYSTEM_MODE)
    except Exception:
        return DEFAULT_SYSTEM_MODE


def load_active_blocked_domains():
    """
    Load blocked domain metadata from the active snapshot file.

    Returns:
        {
            "example.com": {
                "category": "adult",
                "source": "Adult-content protection list",
                "source_url": "https://..."
            }
        }
    """
    if not ACTIVE_BLOCKED_DOMAINS_PATH.exists():
        return {}

    try:
        with ACTIVE_BLOCKED_DOMAINS_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)

        domains = data.get("domains", {})
        if isinstance(domains, dict):
            return domains

        return {}
    except Exception:
        return {}
    
CURRENT_MODE = load_system_mode()
BLOCKED_DOMAIN_METADATA = load_active_blocked_domains()

def find_block_metadata(domain: str):
    """
    Find metadata for exact domains or parent domains.

    Examples:
    www.123movies.com -> 123movies.com
    cdn.ads.example.com -> ads.example.com -> example.com
    """
    domain = domain.lower().strip().rstrip(".")

    # Exact match
    metadata = BLOCKED_DOMAIN_METADATA.get(domain)
    if metadata:
        return metadata

    # Handle www. prefix
    if domain.startswith("www."):
        parent = domain[4:]
        metadata = BLOCKED_DOMAIN_METADATA.get(parent)

        if metadata:
            return metadata

    # Walk up subdomains
    parts = domain.split(".")

    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        metadata = BLOCKED_DOMAIN_METADATA.get(parent)

        if metadata:
            return metadata

    return None
    
def classify_block_from_metadata(domain: str):
    """
    Return (block_category, block_reason, block_source) using saved blocklist metadata
    when available, otherwise fall back to keyword-based classification.
    """
    metadata = find_block_metadata(domain)

    if metadata:
        category = metadata.get("category", "general")
        source_label = metadata.get("source", "SafeConnect protection list")

        reason_map = {
            "adult": "This domain is blocked because it appears in an adult-content protection list.",
            "gambling": "This domain is blocked because it appears in a gambling protection list.",
            "piracy": "This domain is blocked because it appears in an anti-piracy protection list.",
            "threat": "This domain is blocked because it appears in a threat intelligence feed.",
            "url shortener": "This domain is blocked because it appears in a URL shortener protection list.",
            "social media": "This domain is blocked because it appears in a social media protection list.",
            "abused tld": "This domain is blocked because it appears in an abused TLD protection list.",
            "general": "This domain is blocked because it appears in the general SafeConnect protection list.",
        }

        block_reason = reason_map.get(
            category,
            "This domain is blocked by the active SafeConnect protection policy."
        )

        return category, block_reason, source_label

    return classify_block(domain)


def classify_block(domain: str):
    """
    Return (block_category, block_reason, block_source) for a blocked domain.
    """
    d = domain.lower()

    for category, keywords in CATEGORY_RULES.items():
        for kw in keywords:
            if kw in d:
                reason = CATEGORY_EXPLANATIONS.get(
                    category,
                    "This domain is blocked as part of the SafeConnect Extended Protection list."
                )

                return category, reason, ACTIVE_BLOCK_SOURCE
            
    return (
        DEFAULT_BLOCK_CATEGORY, 
        DEFAULT_BLOCK_REASON,
        ACTIVE_BLOCK_SOURCE
    )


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
            response_ip TEXT,
            event_key TEXT,
            block_category TEXT,
            block_reason TEXT,
            block_source TEXT
        );
        """
    )
    # Unique index prevents duplicates across repeated parser runs.
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_dns_events_event_key ON dns_events(event_key);"
    )
    try:
        conn.execute("ALTER TABLE dns_events ADD COLUMN block_source TEXT")
    except sqlite3.OperationalError:
        pass
    conn.commit()

def main():
    if not LOG_PATH.exists():
        print("Log file not found:", LOG_PATH)
        return
    print("[*]Reading:", LOG_PATH)
    print("[*]Writing to DB:", DB_PATH)

    last_processed_line = load_parser_state()
    current_line_number = 0

    try:
        with LOG_PATH.open("r", encoding="utf-8", errors="replace") as f:
            total_lines = sum(1 for _ in f)
    except OSError:
        total_lines = 0

    if total_lines < last_processed_line:
        print("[*] Log appears to have been rotated/truncated. Resetting parser state.")
        last_processed_line = 0

    try:
        conn = sqlite3.connect(DB_PATH)
    except sqlite3.Error as e:
        print("Could not open database:", DB_PATH)
        print("SQLite error:", e)
        return
    
    # Small performance + reliability improvement (useful once dashboard reads while parser writes)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")

    init_db(conn)

    last_query = defaultdict(deque)  # domain -> (timestamp, client_ip, query_type)

    inserted = 0
    skipped = 0
    queries_seen = 0
    answers_seen = 0

    with LOG_PATH.open("r", encoding="utf-8", errors="replace") as f:
        for line_number, raw_line in enumerate(f, start=1):
            current_line_number = line_number

            if line_number <= last_processed_line:
                continue

            line = raw_line.strip()
            if not line:
                continue

            m_query = QUERY_RE.match(line)
            if m_query:
                queries_seen += 1
                ts = m_query.group("ts")
                qtype = m_query.group("qtype")
                domain = m_query.group("domain").rstrip(".")
                client = m_query.group("client")

                last_query[domain].append((ts, client, qtype))
                continue

            # reply + config are basically the same for this project:
            # we just care about "<domain> is <ip>"
            m_reply = REPLY_RE.match(line)
            m_config = None if m_reply else CONFIG_RE.match(line)

            if m_reply or m_config:
                answers_seen += 1
                m2 = m_reply if m_reply else m_config

                domain = m2.group("domain").rstrip(".")
                response = m2.group("response")

                if domain not in last_query or not last_query[domain]:
                    skipped += 1
                    continue

                q_ts, client, qtype = last_query[domain].popleft()

                if response in {"0.0.0.0", "::"}:
                    action = "blocked"
                else:
                    action = "allowed"
                
                if ( 
                    CURRENT_MODE == "monitoring"
                    and action == "allowed"
                    and domain in BLOCKED_DOMAIN_METADATA
                ):
                    action = "would_block"

                # Build a stable key so re-processing the same log lines doesn't create duplicates.
                
                event_key_raw = f"{line_number}|{line}"
                event_key = hashlib.sha256(event_key_raw.encode("utf-8")).hexdigest()

                # Phase 9: enrich blocked events with category + reason
                block_category = None
                block_reason = None
                block_source = None

                if action in {"blocked", "would_block"}:
                    block_category, block_reason, block_source = classify_block_from_metadata(domain)

                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO dns_events
                    (timestamp, client_ip, query_type, domain, action, response_ip, event_key, block_category, block_reason, block_source)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (q_ts, client, qtype, domain, action, response, event_key, block_category, block_reason, block_source),
                )
                if cur.rowcount == 1:
                    inserted += 1
                else:
                    skipped += 1  # duplicate ignored

                # Prevent last_query growing indefinitely
                if not last_query[domain]:
                    del last_query[domain]
                continue

            # Everything else is ignored (forwarded/cached/etc.)
            skipped += 1

    conn.commit()
    conn.close()

    save_parser_state(current_line_number)

    print("[+] Done")
    print("Queries seen:", queries_seen)
    print("Replies/config seen:", answers_seen)

    print(f"Inserted {inserted} events into {DB_PATH} (skipped {skipped} lines)")



if __name__ == "__main__":
    main()

