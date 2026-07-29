#!/usr/bin/env python3
import json
import uuid
import re
import time
import requests
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
BLOCKLIST_DIR = BASE_DIR / "blocklists"
SOURCES_FILE = BLOCKLIST_DIR / "sources.json"
GENERATED_DIR = BLOCKLIST_DIR / "generated"
GENERATED_BLOCKLIST_PATH = BASE_DIR / "blocklists" / "generated" / "safeconnect_blocklist.conf"
LIVE_DNSMASQ_BLOCKLIST_PATH = Path("/etc/dnsmasq.d/safeconnect_blocklist.conf")
FILTERING_CONFIG_PATH = GENERATED_DIR / "safeconnect_blocklist_filtering.conf"
DEPLOYMENT_STATUS_PATH = BASE_DIR / "data" / "deployment_status.json"
ACTIVE_BLOCKED_DOMAINS_PATH = BASE_DIR / "data" / "active_blocked_domains.json"
SYSTEM_MODE_PATH = BASE_DIR / "data" / "system_mode.json"
DEFAULT_SYSTEM_MODE = "filtering"
VALID_SYSTEM_MODES = {"filtering", "monitoring"}

SAFESEARCH_STATE_PATH = BASE_DIR / "data" / "safesearch_state.json"
GENERATED_SAFESEARCH_PATH = GENERATED_DIR / "safeconnect_safesearch.conf"
LIVE_DNSMASQ_SAFESEARCH_PATH = Path("/etc/dnsmasq.d/safeconnect_safesearch.conf")
YOUTUBE_SAFESEARCH_LEVELS = {"moderate", "strict"}




def is_valid_domain(domain: str) -> bool:
    """Basic validation for a domain-style hostname."""
    pattern = r"^(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$"
    return re.fullmatch(pattern, domain) is not None


def is_valid_blocklist_url(source: str) -> bool:
    """Basic validation for a blocklist URL."""
    try:
        parsed = urlparse(source.strip())
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False
    
def ensure_generated_dir() -> None:
    GENERATED_DIR.mkdir(parents=True, exist_ok=True)

def is_reachable_blocklist_url(source: str, timeout: int = 8) -> bool:
    """Check whether a blocklist URL is reachable and returns text content."""
    try:
        response = requests.get(source, timeout=timeout, stream=True)
        response.raise_for_status()

        content_type = response.headers.get("Content-Type", "").lower()
        if "text" in content_type or "plain" in content_type or "octet-stream" in content_type or not content_type:
            return True

        return False
    except Exception:
        return False
    

def load_system_mode() -> str:
    """Load the current operating mode from local JSON config."""
    if not SYSTEM_MODE_PATH.exists():
        return DEFAULT_SYSTEM_MODE

    try:
        with SYSTEM_MODE_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)

        mode = str(data.get("mode", DEFAULT_SYSTEM_MODE)).strip().lower()
        if mode in VALID_SYSTEM_MODES:
            return mode

    except (OSError, json.JSONDecodeError):
        pass

    return DEFAULT_SYSTEM_MODE

def load_safesearch_state() -> dict:
    """Load SafeSearch state from local JSON config."""
    default_state = {
        "enabled": False,
        "google": {"enabled": True},
        "youtube": {"enabled": True, "level": "moderate"},
        "updated_at": None,
    }

    if not SAFESEARCH_STATE_PATH.exists():
        return default_state

    try:
        with SAFESEARCH_STATE_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)

        if not isinstance(data, dict):
            return default_state

        enabled = bool(data.get("enabled", False))

        google = data.get("google", {})
        if not isinstance(google, dict):
            google = {}

        youtube = data.get("youtube", {})
        if not isinstance(youtube, dict):
            youtube = {}

        youtube_level = str(youtube.get("level", "moderate")).strip().lower()
        if youtube_level not in YOUTUBE_SAFESEARCH_LEVELS:
            youtube_level = "moderate"

        return {
            "enabled": enabled,
            "google": {
                "enabled": bool(google.get("enabled", True))
            },
            "youtube": {
                "enabled": bool(youtube.get("enabled", True)),
                "level": youtube_level
            },
            "updated_at": data.get("updated_at"),
        }

    except (OSError, json.JSONDecodeError):
        return default_state
    
def resolve_target_ips(hostname: str) -> list[str]:
    """Resolve A records for a hostname using dig."""
    try:
        result = subprocess.run(
            ["dig", "+short", hostname],
            check=False,
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            return []

        ips = []
        for line in result.stdout.splitlines():
            ip = line.strip()
            if ip and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip):
                ips.append(ip)

        return sorted(set(ips))
    except Exception:
        return []

def write_filtering_blocklist(domains: set[str]) -> Path:
    """Write the prepared filtering dnsmasq config file."""
    ensure_generated_dir()
    content = generate_dnsmasq_config(domains)
    FILTERING_CONFIG_PATH.write_text(content, encoding="utf-8")
    return FILTERING_CONFIG_PATH


def generate_monitoring_dnsmasq_config() -> str:
    """Generate a no-op dnsmasq config for monitoring mode."""
    lines = [
        "# SafeConnect-Pi generated blocklist",
        f"# Generated: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
        "# Mode: monitoring",
        "# Live DNS blocking disabled in monitoring mode.",
        "",
    ]
    return "\n".join(lines)

def generate_safesearch_dnsmasq_config(state: dict) -> str:
    """Generate dnsmasq config for SafeSearch enforcement."""
    lines = [
        "# SafeConnect-Pi generated SafeSearch policy",
        f"# Generated: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
    ]

    if not state.get("enabled", False):
        lines.extend([
            "# SafeSearch: disabled",
            "",
        ])
        return "\n".join(lines)

    google_enabled = state.get("google", {}).get("enabled", True)
    youtube_enabled = state.get("youtube", {}).get("enabled", True)
    youtube_level = state.get("youtube", {}).get("level", "moderate")

    lines.append("# SafeSearch: enabled")
    lines.append("")

    if google_enabled:
        google_ips = resolve_target_ips("forcesafesearch.google.com")
        lines.append("# --- Google SafeSearch ---")
        if google_ips:
            for domain in (
                "www.google.com", 
                "google.com",
                "google.es",
                "www.google.es",
            ):
                for ip in google_ips:
                    lines.append(f"address=/{domain}/{ip}")
        else:
            lines.append("# Warning: could not resolve forcesafesearch.google.com")
        lines.append("")

    if youtube_enabled:
        youtube_target = (
            "restrict.youtube.com"
            if youtube_level == "strict"
            else "restrictmoderate.youtube.com"
        )
        youtube_ips = resolve_target_ips(youtube_target)

        youtube_domains = (
            "www.youtube.com",
            "youtube.com",
            "m.youtube.com",
            "youtubei.googleapis.com",
            "youtube.googleapis.com",
            "www.youtube-nocookie.com",
        )

        lines.append(f"# --- YouTube Restricted Mode ({youtube_level}) ---")
        if youtube_ips:
            for domain in youtube_domains:
                for ip in youtube_ips:
                    lines.append(f"address=/{domain}/{ip}")
        else:
            lines.append(f"# Warning: could not resolve {youtube_target}")
        lines.append("")

    return "\n".join(lines)

def write_safesearch_config() -> Path:
    """Write the prepared SafeSearch dnsmasq config file."""
    ensure_generated_dir()
    state = load_safesearch_state()
    content = generate_safesearch_dnsmasq_config(state)
    GENERATED_SAFESEARCH_PATH.write_text(content, encoding="utf-8")
    return GENERATED_SAFESEARCH_PATH

def save_safesearch_state(state: dict) -> None:
    """Save SafeSearch state to local JSON config."""
    SAFESEARCH_STATE_PATH.parent.mkdir(parents=True, exist_ok=True)

    state["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    with SAFESEARCH_STATE_PATH.open("w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def save_active_blocked_domains(domain_metadata: dict[str, dict]):
    """Save the final effective blocked domain metadata for later monitoring comparisons."""
    ACTIVE_BLOCKED_DOMAINS_PATH.parent.mkdir(parents=True, exist_ok=True)

    sorted_domains = dict(sorted(domain_metadata.items()))

    payload = {
        "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "domain_count": len(sorted_domains),
        "domains": sorted_domains,
    }

    with ACTIVE_BLOCKED_DOMAINS_PATH.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def add_blocklist_entry(source: str) -> bool:
    """Add a new blocklist source if it does not already exist and is reachable."""
    source = source.strip()

    if not source or not is_valid_blocklist_url(source):
        return False
    
    if not is_reachable_blocklist_url(source):
        return False

    entries = load_blocklist_sources()

    for entry in entries:
        if entry.get("source", "").strip().lower() == source.lower():
            return False

    entries.append({
        "id": str(uuid.uuid4())[:8],
        "source": source,
        "format": "dnsmasq",
        "enabled": True,
        "pending_update": True
    })

    save_blocklist_sources(entries)
    return True

def load_blocklist_sources() -> list:
    """Load blocklist sources from JSON file."""
    if not SOURCES_FILE.exists():
        return []

    try:
        with SOURCES_FILE.open("r", encoding="utf-8") as f:
            data = json.load(f)

        if isinstance(data, list):
            for entry in data:
                if "pending_update" not in entry:
                    entry["pending_update"] = False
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

            entry["pending_update"] = True
                  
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

def clear_blocklist_pending_updates() -> None:
    """Clear pending_update flags after a successful configuration apply."""
    entries = load_blocklist_sources()

    for entry in entries:
        entry["pending_update"] = False

    save_blocklist_sources(entries)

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

def extract_domains_from_text(text: str) -> set[str]:
    """Extract domains from dnsmasq-style, hosts-style, or plain domain lists."""
    domains = set()

    for raw_line in text.splitlines():
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        # dnsmasq format: address=/example.com/0.0.0.0
        if line.startswith("address=/"):
            parts = line.split("/")
            if len(parts) >= 3:
                domain = parts[1].strip().lower()
                if domain:
                    domains.add(domain)
            continue

        # hosts format: local=/example.com/
        if line.startswith("local=/"):
            parts = line.split("/")
            if len(parts) >= 3:
                domain = parts[1].strip().lower()
                if domain:
                    domains.add(domain)
            continue

        # dnsmasq format: server=/example.com/
        if line.startswith("server=/"):
            parts = line.split("/")
            if len(parts) >= 3:
                domain = parts[1].strip().lower()
                if domain:
                    domains.add(domain)
            continue

        # hosts format: 0.0.0.0 example.com
        if line.startswith("0.0.0.0 ") or line.startswith("127.0.0.1 "):
            parts = line.split()
            if len(parts) >= 2:
                domain = parts[1].strip().lower()
                if domain:
                    domains.add(domain)
            continue

        # plain domain format
        if is_valid_domain(line.lower()):
            domains.add(line.lower())

    return domains

def download_blocklist(source_url: str, timeout: int = 15) -> str | None:
    """Download a blocklist and return its text content."""
    try:
        response = requests.get(source_url, timeout=timeout)
        response.raise_for_status()
        return response.text
    except Exception:
        return None
    
def classify_source_url(source_url: str) -> tuple[str, str]:
    """Infer a block category and source label from a blocklist source URL."""
    s = source_url.strip().lower()
    if "fake" in s:
        return "scam", "Fake and scam domain protection"

    if "porn" in s:
        return "adult", "Adult-content protection list"

    if "gambling" in s:
        return "gambling", "Gambling protection list"

    if "anti.piracy" in s:
        return "piracy", "Piracy and illegal streaming protection"

    if "tif" in s:
        return "threat", "Threat intelligence feed"

    if "urlshortener" in s:
        return "url shortener", "URL shortener protection list"

    if "social" in s:
        return "social media", "Social media protection list"

    if "spam-tlds-adblock" in s:
        return "abused tld", "Abused TLD protection list"

    if s.endswith("pro.txt") or "/pro." in s or "/pro/" in s:
        return "general", "Ads, tracking and telemetry protection"

    return "general", "SafeConnect protection list"

CATEGORY_PRIORITY = {
    "general": 1,
    "url shortener": 2,
    "social media": 3,
    "abused tld": 4,
    "gambling": 5,
    "piracy": 6,
    "adult": 7,
    "threat": 8,
    "scam": 9,
}

def should_replace_category(existing_category: str, new_category: str) -> bool:
    """Return True if the new category is more specific/useful than the existing one."""
    return CATEGORY_PRIORITY.get(new_category, 0) > CATEGORY_PRIORITY.get(existing_category, 0)

def build_effective_blocked_domain_metadata() -> tuple[dict[str, dict], list[str]]:
    """
    Build the final blocked domain metadata from enabled blocklists,
    removing any enabled whitelist domains.

    Returns (domain_metadata, notices)

    domain_metadata format:
    {
        "example.com": {
            "category": "adult",
            "source": "Adult-content protection list",
            "source_url": "https://..."
        }
    }
    """
    notices = []
    domain_metadata: dict[str, dict] = {}

    blocklists = load_blocklist_sources()
    whitelist = load_whitelist_entries()

    enabled_sources = [b for b in blocklists if b.get("enabled")]
    enabled_whitelist = {
        w.get("domain", "").strip().lower()
        for w in whitelist
        if w.get("enabled") and w.get("domain")
    }

    print(f"[DEBUG] Enabled blocklists: {len(enabled_sources)}")
    print(f"[DEBUG] Enabled whitelist entries: {len(enabled_whitelist)}")

    for entry in enabled_sources:
        source = entry.get("source", "").strip()
        if not source:
            continue

        print(f"[DEBUG] Downloading: {source}")
        text = download_blocklist(source)

        if text is None:
            print(f"[DEBUG] Failed download: {source}")
            notices.append(f"Failed to download: {source}")
            continue

        print(f"[DEBUG] Downloaded {len(text)} characters from {source}")
        domains = extract_domains_from_text(text)
        print(f"[DEBUG] Extracted {len(domains)} domains from {source}")

        category, source_label = classify_source_url(source)

        for domain in domains:
            if domain in enabled_whitelist:
                continue

            if domain not in domain_metadata:
                domain_metadata[domain] = {
                    "category": category,
                    "source": source_label,
                    "source_url": source,
                }
            else:
                existing_category = domain_metadata[domain].get("category", "general")
                if should_replace_category(existing_category, category):
                    domain_metadata[domain] = {
                        "category": category,
                        "source": source_label,
                        "source_url": source,
                    }

        notices.append(f"Loaded {len(domains)} domains from {source}")

    if enabled_whitelist:
        notices.append(f"Applied {len(enabled_whitelist)} whitelist overrides")

    print(f"[DEBUG] Final blocked domains: {len(domain_metadata)}")
    return domain_metadata, notices

    
def build_effective_blocked_domains() -> tuple[set[str], list[str]]:
    """
    Build the final blocked domain set from enabled blocklists,
    removing any enabled whitelist domains.
    Returns (domains, notices).
    """
    notices = []
    blocked_domains = set()

    blocklists = load_blocklist_sources()
    whitelist = load_whitelist_entries()

    enabled_sources = [b for b in blocklists if b.get("enabled")]
    enabled_whitelist = {
        w.get("domain", "").strip().lower()
        for w in whitelist
        if w.get("enabled") and w.get("domain")
    }

    print(f"[DEBUG] Enabled blocklists: {len(enabled_sources)}")
    print(f"[DEBUG] Enabled whitelist entries: {len(enabled_whitelist)}")

    for entry in enabled_sources:
        source = entry.get("source", "").strip()
        if not source:
            continue

        print(f"[DEBUG] Downloading: {source}")
        text = download_blocklist(source)

        if text is None:
            print(f"[DEBUG] Failed download: {source}")
            notices.append(f"Failed to download: {source}")
            continue

        print(f"[DEBUG] Downloaded {len(text)} characters from {source}")
        domains = extract_domains_from_text(text)
        print(f"[DEBUG] Extracted {len(domains)} domains from {source}")

        blocked_domains.update(domains)
        notices.append(f"Loaded {len(domains)} domains from {source}")

    if enabled_whitelist:
        before = len(blocked_domains)
        blocked_domains = {d for d in blocked_domains if d not in enabled_whitelist}
        after = len(blocked_domains)
        print(f"[DEBUG] Whitelist removed {before - after} domains")


        notices.append(f"Applied {len(enabled_whitelist)} whitelist overrides")

    print(f"[DEBUG] Final blocked domains: {len(blocked_domains)}")
    return blocked_domains, notices

def generate_dnsmasq_config(domains: set[str]) -> str:
    """Generate dnsmasq config lines for blocked domains."""
    lines = [
        "# SafeConnect-Pi generated blocklist",
        f"# Generated: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
        "",
    ]

    for domain in sorted(domains):
        lines.append(f"address=/{domain}/0.0.0.0")
        lines.append(f"address=/{domain}/::")

    lines.append("")
    return "\n".join(lines)


def apply_blocklist_configuration() -> dict:
    """
    Build and write the effective blocklist configuration.
    Returns a summary dict.
    """
    try:
        domain_metadata, notices = build_effective_blocked_domain_metadata()
        domains = set(domain_metadata.keys())

        mode = load_system_mode()

        save_active_blocked_domains(domain_metadata)
        output_file = write_filtering_blocklist(domains)

        failed_sources = [n for n in notices if n.startswith("Failed to download:")]
        loaded_sources = [n for n in notices if n.startswith("Loaded ")]
        whitelist_notices = [n for n in notices if n.startswith("Applied ")]

        return {
            "success": True,
            "domain_count": len(domains),
            "output_file": str(output_file),
            "notices": notices,
            "loaded_count": len(loaded_sources),
            "failed_count": len(failed_sources),
            "whitelist_count": len(whitelist_notices),
            "failed_sources": failed_sources,
            "mode": mode,
        }
    except Exception as exc:
        return {
            "success": False,
            "domain_count": 0,
            "output_file": "",
            "notices": [],
            "loaded_count": 0,
            "failed_count": 0,
            "whitelist_count": 0,
            "failed_sources": [],
            "error": str(exc),
        }

def validate_and_restart_dnsmasq() -> dict:
    """Validate dnsmasq configuration and restart the service."""
    try:
        test_result = subprocess.run(
            ["sudo", "dnsmasq", "--test"],
            check=False,
            capture_output=True,
            text=True
        )

        if test_result.returncode != 0:
            return {
                "success": False,
                "message": f"dnsmasq validation failed: {test_result.stderr.strip() or test_result.stdout.strip()}"
            }

        restart_result = subprocess.run(
            ["sudo", "systemctl", "restart", "dnsmasq"],
            check=False,
            capture_output=True,
            text=True
        )

        if restart_result.returncode != 0:
            return {
                "success": False,
                "message": f"dnsmasq restart failed: {restart_result.stderr.strip() or restart_result.stdout.strip()}"
            }

        return {
            "success": True,
            "message": "Configuration applied and dnsmasq restarted successfully."
        }

    except Exception as exc:
        return {
            "success": False,
            "message": f"Deployment error: {exc}"
        }
    
def deploy_safesearch_to_dnsmasq() -> dict:
    """Copy the prepared SafeSearch config into the live dnsmasq include path."""
    if not GENERATED_SAFESEARCH_PATH.exists():
        return {
            "success": False,
            "message": "Generated SafeSearch file was not found."
        }

    try:
        subprocess.run(
            ["sudo", "cp", str(GENERATED_SAFESEARCH_PATH), str(LIVE_DNSMASQ_SAFESEARCH_PATH)],
            check=True,
            capture_output=True,
            text=True
        )

        return {
            "success": True,
            "message": "SafeSearch config copied successfully."
        }

    except Exception as exc:
        return {
            "success": False,
            "message": f"SafeSearch deployment error: {exc}"
        }

def deploy_blocklist_to_dnsmasq() -> dict:
    """Copy the prepared blocklist config into the live dnsmasq include path."""
    if not GENERATED_BLOCKLIST_PATH.exists():
        return {
            "success": False,
            "message": "Generated blocklist file was not found."
        }

    try:
        subprocess.run(
            ["sudo", "cp", str(GENERATED_BLOCKLIST_PATH), str(LIVE_DNSMASQ_BLOCKLIST_PATH)],
            check=True,
            capture_output=True,
            text=True
        )

        return {
            "success": True,
            "message": "Blocklist config copied successfully."
        }

    except Exception as exc:
        return {
            "success": False,
            "message": f"Blocklist deployment error: {exc}"
        }

    
def write_deployment_status(status, domain_count=0, message=""):
    """
    Persist the latest deployment status so the UI can display
    operational feedback beyond temporary flash messages.
    """
    
    DEPLOYMENT_STATUS_PATH.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "last_applied": datetime.now().isoformat(timespec="seconds"),
        "status": status,              # success / warning / failed
        "domain_count": domain_count,
        "message": message
    }

    with open(DEPLOYMENT_STATUS_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def read_deployment_status():
    """
    Return the last known deployment status. If none exists yet,
    return a safe default object.
    """
   

    if not DEPLOYMENT_STATUS_PATH.exists():
        return {
            "last_applied": None,
            "status": "unknown",
            "domain_count": 0,
            "message": "No deployment has been recorded yet."
        }

    try:
        with open(DEPLOYMENT_STATUS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {
            "last_applied": None,
            "status": "failed",
            "domain_count": 0,
            "message": "Deployment status file could not be read."
        }
    
def deploy_current_mode_configuration():
    """
    Deploy the correct dnsmasq blocklist according to the current system mode,
    plus the current SafeSearch policy.
    """
    ensure_generated_dir()

    mode = load_system_mode()

    if mode == "monitoring":
        content = generate_monitoring_dnsmasq_config()
        GENERATED_BLOCKLIST_PATH.write_text(content, encoding="utf-8")

    elif mode == "filtering":
        if not FILTERING_CONFIG_PATH.exists():
            return {
                "success": False,
                "message": "Filtering config not prepared. Please apply configuration first."
            }

        GENERATED_BLOCKLIST_PATH.write_text(
            FILTERING_CONFIG_PATH.read_text(encoding="utf-8"),
            encoding="utf-8"
        )

    else:
        return {
            "success": False,
            "message": f"Unknown mode: {mode}"
        }

    write_safesearch_config()

    blocklist_result = deploy_blocklist_to_dnsmasq()
    if not blocklist_result.get("success"):
        return blocklist_result

    safesearch_result = deploy_safesearch_to_dnsmasq()
    if not safesearch_result.get("success"):
        return safesearch_result

    return validate_and_restart_dnsmasq()
