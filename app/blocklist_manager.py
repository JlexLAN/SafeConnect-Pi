#!/usr/bin/env python3
import json
import uuid
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
BLOCKLIST_DIR = BASE_DIR / "blocklists"
SOURCES_FILE = BLOCKLIST_DIR / "sources.json"


def is_valid_domain(domain: str) -> bool:
    """Basic domain validation."""
    pattern = r"^[a-z0-9.-]+\.[a-z]{2,}$"
    return re.match(pattern, domain) is not None

def load_blocklist_sources() -> list:
    """Load blocklist sources from JSON file."""
    if not SOURCES_FILE.exists():
        return []

    try:
        with SOURCES_FILE.open("r", encoding="utf-8") as f:
            data = json.load(f)

        if isinstance(data, list):
            return data
    except (OSError, json.JSONDecodeError):
        pass

    return []

def toggle_blocklist_entry(source: str) -> bool:
    """Toggle enabled state for a blocklist entry by source."""
    entries = load_blocklist_sources()

    for entry in entries:
        if entry.get("source") == source:
            entry["enabled"] = not entry.get("enabled", False)
            save_blocklist_sources(entries)
            return True

    return False

def remove_blocklist_entry(source: str) -> bool:
    """Remove a blocklist entry by source."""
    entries = load_blocklist_sources()

    new_entries = [e for e in entries if e.get("source") != source]

    if len(new_entries) != len(entries):
        save_blocklist_sources(new_entries)
        return True

    return False

def save_blocklist_sources(entries: list) -> None:
    """Save blocklist sources to JSON file."""
    with SOURCES_FILE.open("w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)

def load_whitelist_entries() -> list:
    """Load whitelist entries from JSON file."""
    whitelist_file = BLOCKLIST_DIR / "whitelist.json"

    if not whitelist_file.exists():
        return []

    try:
        with whitelist_file.open("r", encoding="utf-8") as f:
            data = json.load(f)

        if isinstance(data, list):
            return data
    except (OSError, json.JSONDecodeError):
        pass

    return []

def save_whitelist_entries(entries: list) -> None:
    """Save whitelist entries to JSON file."""
    whitelist_file = BLOCKLIST_DIR / "whitelist.json"

    with whitelist_file.open("w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)

def normalise_domain(domain: str) -> str:
    """Normalise a user-supplied domain string."""
    domain = domain.strip().lower()

    if domain.startswith("http://"):
        domain = domain[len("http://"):]

    if domain.startswith("https://"):
        domain = domain[len("https://"):]

    domain = domain.strip("/")
    return domain


def add_whitelist_entry(domain: str) -> bool:
    """Add a new whitelist entry if it does not already exist."""
    domain = normalise_domain(domain)

    if not domain or not is_valid_domain(domain):
        return False

    entries = load_whitelist_entries()

    for entry in entries:
        if entry.get("domain", "").strip().lower() == domain:
            return False

    entries.append({
        "id": str(uuid.uuid4())[:8],
        "domain": domain,
        "enabled": True
    })

    save_whitelist_entries(entries)
    return True   

  

def remove_whitelist_entry(entry_id: str) -> bool:
    """Remove a whitelist entry by id."""
    entries = load_whitelist_entries()

    new_entries = [e for e in entries if e.get("id") != entry_id]

    if len(new_entries) != len(entries):
        save_whitelist_entries(new_entries)
        return True

    return False

def toggle_whitelist_entry(entry_id: str) -> bool:
    """Toggle enabled state for a whitelist entry by id."""
    entries = load_whitelist_entries()

    for entry in entries:
        if entry.get("id") == entry_id:
            entry["enabled"] = not entry.get("enabled", False)
            save_whitelist_entries(entries)
            return True

    return False