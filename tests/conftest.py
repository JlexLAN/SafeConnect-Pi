"""
Test setup: point every data path at a temporary folder so tests never touch
a real deployment's files, and never call sudo.
"""
import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Must be set before the app is imported.
_SESSION_TMP = Path(tempfile.mkdtemp(prefix="safeconnect-tests-"))
os.environ.setdefault("SAFECONNECT_DB", str(_SESSION_TMP / "import.db"))
os.environ.setdefault("SAFECONNECT_SECRET_KEY", "test-secret-key")
os.environ.pop("SAFECONNECT_LAN_SUBNETS", None)


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    """Redirect all project data/blocklist paths to tmp_path."""
    from app import common, blocklist_manager as bm

    data = tmp_path / "data"
    blocklists = tmp_path / "blocklists"
    generated = blocklists / "generated"
    data.mkdir()
    generated.mkdir(parents=True)

    monkeypatch.setattr(common, "DATA_DIR", data)
    monkeypatch.setattr(common, "DB_PATH", data / "dns_logs.db")
    monkeypatch.setattr(common, "SETTINGS_PATH", data / "settings.json")
    monkeypatch.setattr(common, "SYSTEM_MODE_PATH", data / "system_mode.json")

    for name, value in {
        "BLOCKLIST_DIR": blocklists,
        "SOURCES_FILE": blocklists / "sources.json",
        "WHITELIST_FILE": blocklists / "whitelist.json",
        "GENERATED_DIR": generated,
        "GENERATED_BLOCKLIST_PATH": generated / "safeconnect_blocklist.conf",
        "GENERATED_SAFESEARCH_PATH": generated / "safeconnect_safesearch.conf",
        "LIVE_DNSMASQ_BLOCKLIST_PATH": tmp_path / "live" / "safeconnect_blocklist.conf",
        "LIVE_DNSMASQ_SAFESEARCH_PATH": tmp_path / "live" / "safeconnect_safesearch.conf",
        "FILTERING_CONFIG_PATH": generated / "safeconnect_blocklist_filtering.conf",
        "LAST_GOOD_BLOCKLIST_PATH": generated / "last_good_blocklist.conf",
        "LAST_GOOD_SAFESEARCH_PATH": generated / "last_good_safesearch.conf",
        "DEPLOYMENT_STATUS_PATH": data / "deployment_status.json",
        "ACTIVE_BLOCKED_DOMAINS_PATH": data / "active_blocked_domains.json",
        "SAFESEARCH_STATE_PATH": data / "safesearch_state.json",
        "LOCK_PATH": data / ".deploy.lock",
    }.items():
        monkeypatch.setattr(bm, name, value)

    # SafeSearch tests must not depend on real DNS.
    monkeypatch.setattr(
        bm, "resolve_target_ips",
        lambda host, record_type="A": ["216.239.38.120"] if record_type == "A" else ["2001:4860:4802:32::78"],
    )
    return tmp_path
