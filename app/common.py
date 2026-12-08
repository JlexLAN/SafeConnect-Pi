"""
Shared helpers for the SafeConnect-Pi dashboard, blocklist manager and scripts.

Everything that more than one component needs lives here so there is a single
source of truth: project paths, the DNS event database schema, the system mode,
local settings (such as which subnets count as the home LAN), timestamp
handling and safe JSON writes.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = Path(os.environ.get("SAFECONNECT_DB", DATA_DIR / "dns_logs.db"))
SETTINGS_PATH = DATA_DIR / "settings.json"
SYSTEM_MODE_PATH = DATA_DIR / "system_mode.json"

DEFAULT_SYSTEM_MODE = "filtering"
VALID_SYSTEM_MODES = {"filtering", "monitoring"}

# Private address ranges. By default any client in these ranges counts as a
# home-network device, so the dashboard works on 192.168.0.x, 192.168.1.x,
# 10.x and IPv6 ULA networks without changes.
DEFAULT_LAN_SUBNETS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
]

ISO_FORMAT = "%Y-%m-%dT%H:%M:%S"


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------

def write_json_atomic(path: Path, data: Any, indent: int | None = 2) -> None:
    """
    Write JSON to a temporary file and rename it into place, so a crash or
    power cut mid-write never leaves an empty or half-written file behind.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=indent)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_text_atomic(path: Path, text: str) -> None:
    """Write text via a temporary file and rename, like write_json_atomic."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_json(path: Path, default: Any = None) -> Any:
    """Read a JSON file, returning default if it is missing or invalid."""
    try:
        with Path(path).open("r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


# ---------------------------------------------------------------------------
# System mode
# ---------------------------------------------------------------------------

def load_system_mode() -> str:
    """Return the current operating mode ('filtering' or 'monitoring')."""
    data = read_json(SYSTEM_MODE_PATH, default={})
    if not isinstance(data, dict):
        return DEFAULT_SYSTEM_MODE

    mode = str(data.get("mode", DEFAULT_SYSTEM_MODE)).strip().lower()
    return mode if mode in VALID_SYSTEM_MODES else DEFAULT_SYSTEM_MODE


def save_system_mode(mode: str) -> bool:
    """Persist the operating mode. Returns False for an invalid mode or write error."""
    if mode not in VALID_SYSTEM_MODES:
        return False

    try:
        write_json_atomic(SYSTEM_MODE_PATH, {"mode": mode})
        return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Local settings
# ---------------------------------------------------------------------------

def load_settings() -> dict:
    """Load optional local settings from data/settings.json."""
    data = read_json(SETTINGS_PATH, default={})
    return data if isinstance(data, dict) else {}


def get_lan_networks() -> list:
    """
    Return the networks whose clients count as home-network devices.

    Order of precedence:
    1. SAFECONNECT_LAN_SUBNETS environment variable (comma separated)
    2. "lan_subnets" list in data/settings.json
    3. All private IPv4/IPv6 ranges
    """
    raw = os.environ.get("SAFECONNECT_LAN_SUBNETS")
    if raw:
        subnets = [s.strip() for s in raw.split(",") if s.strip()]
    else:
        subnets = load_settings().get("lan_subnets") or DEFAULT_LAN_SUBNETS

    networks = []
    for subnet in subnets:
        try:
            networks.append(ipaddress.ip_network(str(subnet).strip(), strict=False))
        except ValueError:
            continue

    return networks or [ipaddress.ip_network(s) for s in DEFAULT_LAN_SUBNETS]


def is_lan_client(ip: str | None, networks: list | None = None) -> bool:
    """Return True if ip is a home-network client (not loopback, inside a LAN subnet)."""
    if not ip:
        return False

    try:
        addr = ipaddress.ip_address(str(ip).split("%", 1)[0])
    except ValueError:
        return False

    if addr.is_loopback:
        return False

    nets = networks if networks is not None else get_lan_networks()
    return any(addr in net for net in nets if net.version == addr.version)


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------

def syslog_to_datetime(ts: str, now: datetime | None = None) -> datetime | None:
    """
    Convert a year-less syslog timestamp such as 'Dec  8 10:00:01' to a
    datetime. dnsmasq does not log the year, so the current year is assumed,
    and if that would put the time more than a day in the future the previous
    year is used instead (this handles logs read just after New Year).
    """
    now = now or datetime.now()
    try:
        parsed = datetime.strptime(f"{now.year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")
    except (ValueError, AttributeError):
        return None

    if parsed > now + timedelta(days=1):
        parsed = parsed.replace(year=parsed.year - 1)

    return parsed


def parse_event_timestamp(ts: str | None) -> datetime | None:
    """Parse a stored event timestamp (ISO format, or legacy syslog format)."""
    if not ts:
        return None

    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return syslog_to_datetime(ts)


def to_iso(dt: datetime) -> str:
    return dt.strftime(ISO_FORMAT)


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

DNS_EVENT_COLUMNS = {
    "timestamp": "TEXT",
    "client_ip": "TEXT",
    "query_type": "TEXT",
    "domain": "TEXT",
    "action": "TEXT",
    "response_ip": "TEXT",
    "event_key": "TEXT",
    "block_category": "TEXT",
    "block_reason": "TEXT",
    "block_source": "TEXT",
}


def init_db(conn: sqlite3.Connection) -> None:
    """
    Create or upgrade the dns_events table.

    Used by both the dashboard and the log parser, so whichever starts first
    creates the same schema. Older databases are upgraded in place: missing
    columns are added and year-less syslog timestamps are rewritten in ISO
    format so they sort and filter correctly.
    """
    columns_sql = ",\n            ".join(f"{name} {kind}" for name, kind in DNS_EVENT_COLUMNS.items())
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS dns_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            {columns_sql}
        )
        """
    )

    existing = {row[1] for row in conn.execute("PRAGMA table_info(dns_events)")}
    for name, kind in DNS_EVENT_COLUMNS.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE dns_events ADD COLUMN {name} {kind}")

    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_dns_events_event_key ON dns_events(event_key)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_events_timestamp ON dns_events(timestamp)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_events_action_ts ON dns_events(action, timestamp)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_events_client_ts ON dns_events(client_ip, timestamp)")

    migrate_legacy_timestamps(conn)
    conn.commit()


def migrate_legacy_timestamps(conn: sqlite3.Connection) -> int:
    """Rewrite syslog-style timestamps ('Dec  8 10:00:01') as ISO timestamps."""
    rows = conn.execute(
        "SELECT id, timestamp FROM dns_events "
        "WHERE timestamp IS NOT NULL AND timestamp != '' AND timestamp NOT GLOB '[0-9]*'"
    ).fetchall()

    updates = []
    for row_id, ts in rows:
        parsed = syslog_to_datetime(ts)
        if parsed:
            updates.append((to_iso(parsed), row_id))

    if updates:
        conn.executemany("UPDATE dns_events SET timestamp = ? WHERE id = ?", updates)

    return len(updates)


def connect_db(path: Path | None = None) -> sqlite3.Connection:
    """Open the event database with the settings used everywhere in the project."""
    db_path = Path(path or DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn
