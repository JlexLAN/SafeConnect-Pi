#!/usr/bin/env python3
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
BLOCKLIST_DIR = BASE_DIR / "blocklists"
SOURCES_FILE = BLOCKLIST_DIR / "sources.json"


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