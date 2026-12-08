#!/usr/bin/env python3
"""
Blocklist, whitelist and SafeSearch management for SafeConnect-Pi.

This module builds the dnsmasq configuration from the enabled blocklist
sources, and deploys it safely:

1. The new config is generated and syntax-checked on its own.
2. It is copied into /etc/dnsmasq.d and the full dnsmasq config is tested.
3. Only if that passes is dnsmasq restarted. If anything fails, the last
   known-good config is put back so a reboot never starts dnsmasq with a
   broken config.
"""
from __future__ import annotations

import fcntl
import logging
import re
import shutil
import subprocess
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests

from app.common import (
    BASE_DIR,
    DATA_DIR,
    load_system_mode,
    read_json,
    write_json_atomic,
    write_text_atomic,
)

log = logging.getLogger(__name__)

BLOCKLIST_DIR = BASE_DIR / "blocklists"
SOURCES_FILE = BLOCKLIST_DIR / "sources.json"
WHITELIST_FILE = BLOCKLIST_DIR / "whitelist.json"
GENERATED_DIR = BLOCKLIST_DIR / "generated"

# Files handed to dnsmasq. These paths must match the restricted sudoers rules.
GENERATED_BLOCKLIST_PATH = GENERATED_DIR / "safeconnect_blocklist.conf"
GENERATED_SAFESEARCH_PATH = GENERATED_DIR / "safeconnect_safesearch.conf"
LIVE_DNSMASQ_BLOCKLIST_PATH = Path("/etc/dnsmasq.d/safeconnect_blocklist.conf")
LIVE_DNSMASQ_SAFESEARCH_PATH = Path("/etc/dnsmasq.d/safeconnect_safesearch.conf")

# Prepared filtering config (kept so switching modes does not re-download lists).
FILTERING_CONFIG_PATH = GENERATED_DIR / "safeconnect_blocklist_filtering.conf"

# Last configuration that dnsmasq accepted, used for rollback.
LAST_GOOD_BLOCKLIST_PATH = GENERATED_DIR / "last_good_blocklist.conf"
LAST_GOOD_SAFESEARCH_PATH = GENERATED_DIR / "last_good_safesearch.conf"

DEPLOYMENT_STATUS_PATH = DATA_DIR / "deployment_status.json"
ACTIVE_BLOCKED_DOMAINS_PATH = DATA_DIR / "active_blocked_domains.json"
SAFESEARCH_STATE_PATH = DATA_DIR / "safesearch_state.json"
LOCK_PATH = DATA_DIR / ".deploy.lock"

YOUTUBE_SAFESEARCH_LEVELS = {"moderate", "strict"}

GOOGLE_SAFESEARCH_DOMAINS = (
    "www.google.com",
    "google.com",
    "www.google.es",
    "google.es",
    "www.google.co.uk",
    "google.co.uk",
)

YOUTUBE_RESTRICTED_DOMAINS = (
    "www.youtube.com",
    "youtube.com",
    "m.youtube.com",
    "youtubei.googleapis.com",
    "youtube.googleapis.com",
    "www.youtube-nocookie.com",
)

# Names that must never be blocked, whatever a downloaded list contains.
PROTECTED_DOMAINS = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
}

DNSMASQ_BIN = shutil.which("dnsmasq") or "/usr/sbin/dnsmasq"


# ---------------------------------------------------------------------------
# Locking
# ---------------------------------------------------------------------------

@contextmanager
def deployment_lock():
    """
    Serialise configuration changes between the dashboard and the daily
    updater, so they never write the same files at the same time.
    """
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_PATH.open("w") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:(?!-)[a-z0-9_-]{1,63}(?<!-)\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)


def is_valid_domain(domain: str) -> bool:
    """Validate a domain name (allows underscores and punycode TLDs)."""
    return bool(domain) and DOMAIN_RE.fullmatch(domain) is not None


def is_blockable_domain(domain: str) -> bool:
    """True if a domain is valid and safe to put in the dnsmasq blocklist."""
    return is_valid_domain(domain) and domain not in PROTECTED_DOMAINS


def is_valid_blocklist_url(source: str) -> bool:
    """Basic validation for a blocklist URL."""
    try:
        parsed = urlparse(source.strip())
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except ValueError:
        return False


def is_reachable_blocklist_url(source: str, timeout: int = 8) -> bool:
    """Check whether a blocklist URL is reachable and returns text content."""
    try:
        with requests.get(source, timeout=timeout, stream=True) as response:
            response.raise_for_status()
            content_type = response.headers.get("Content-Type", "").lower()
            return (
                not content_type
                or "text" in content_type
                or "plain" in content_type
                or "octet-stream" in content_type
            )
    except requests.RequestException:
        return False


def ensure_generated_dir() -> None:
    GENERATED_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Blocklist sources
# ---------------------------------------------------------------------------

def load_blocklist_sources() -> list:
    """Load blocklist sources from JSON file."""
    data = read_json(SOURCES_FILE, default=[])
    if not isinstance(data, list):
        return []

    for entry in data:
        entry.setdefault("pending_update", False)
    return data


def save_blocklist_sources(entries: list) -> None:
    write_json_atomic(SOURCES_FILE, entries)


def add_blocklist_entry(source: str, category: str | None = None) -> bool:
    """Add a new blocklist source if it does not already exist and is reachable."""
    source = source.strip()

    if not source or not is_valid_blocklist_url(source):
        return False

    entries = load_blocklist_sources()
    if any(e.get("source", "").strip().lower() == source.lower() for e in entries):
        return False

    if not is_reachable_blocklist_url(source):
        return False

    entry = {
        "id": str(uuid.uuid4())[:8],
        "source": source,
        "format": "dnsmasq",
        "enabled": True,
        "pending_update": True,
    }
    if category:
        entry["category"] = category

    entries.append(entry)
    save_blocklist_sources(entries)
    return True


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


def clear_blocklist_pending_updates() -> None:
    """Clear pending_update flags after a successful configuration apply."""
    entries = load_blocklist_sources()
    for entry in entries:
        entry["pending_update"] = False
    save_blocklist_sources(entries)


# ---------------------------------------------------------------------------
# Whitelist
# ---------------------------------------------------------------------------

def load_whitelist_entries() -> list:
    data = read_json(WHITELIST_FILE, default=[])
    return data if isinstance(data, list) else []


def save_whitelist_entries(entries: list) -> None:
    write_json_atomic(WHITELIST_FILE, entries)


def normalise_domain(domain: str) -> str:
    """Normalise a user-supplied domain or URL to a bare hostname."""
    domain = domain.strip().lower()

    for prefix in ("http://", "https://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]

    domain = domain.split("/", 1)[0]
    domain = domain.split(":", 1)[0]
    return domain.strip(".")


def add_whitelist_entry(domain: str) -> bool:
    """Add a new whitelist entry if it does not already exist."""
    domain = normalise_domain(domain)

    if not is_valid_domain(domain):
        return False

    entries = load_whitelist_entries()
    if any(e.get("domain", "").strip().lower() == domain for e in entries):
        return False

    entries.append({
        "id": str(uuid.uuid4())[:8],
        "domain": domain,
        "enabled": True,
    })
    save_whitelist_entries(entries)
    return True


def remove_whitelist_entry(entry_id: str) -> bool:
    entries = load_whitelist_entries()
    new_entries = [e for e in entries if e.get("id") != entry_id]

    if len(new_entries) != len(entries):
        save_whitelist_entries(new_entries)
        return True

    return False


def toggle_whitelist_entry(entry_id: str) -> bool:
    entries = load_whitelist_entries()

    for entry in entries:
        if entry.get("id") == entry_id:
            entry["enabled"] = not entry.get("enabled", False)
            save_whitelist_entries(entries)
            return True

    return False


def get_enabled_whitelist() -> set[str]:
    return {
        normalise_domain(w.get("domain", ""))
        for w in load_whitelist_entries()
        if w.get("enabled") and w.get("domain")
    }


def is_whitelisted(domain: str, whitelist: set[str]) -> bool:
    """True if domain or any parent domain is whitelisted."""
    parts = domain.split(".")
    return any(".".join(parts[i:]) in whitelist for i in range(len(parts)))


# ---------------------------------------------------------------------------
# Parsing downloaded lists
# ---------------------------------------------------------------------------

def _domain_from_slashes(line: str) -> str:
    parts = line.split("/")
    return parts[1].strip().lower() if len(parts) >= 3 else ""


def extract_domains_from_text(text: str) -> set[str]:
    """
    Extract domains from dnsmasq-style, hosts-style, adblock-style or plain
    domain lists. Every value is validated, so malformed lines, IP addresses,
    single-label names (such as 'lan') and localhost entries are dropped.
    """
    domains = set()

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("!"):
            continue

        if line.startswith(("address=/", "local=/", "server=/")):
            candidate = _domain_from_slashes(line)
        elif line.startswith("||") and line.endswith("^"):
            candidate = line[2:-1].strip().lower()
        else:
            parts = line.split()
            if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1", "::", "::1"}:
                candidate = parts[1].strip().lower()
            elif len(parts) == 1:
                candidate = parts[0].lower()
            else:
                continue

        candidate = candidate.rstrip(".")
        if is_blockable_domain(candidate):
            domains.add(candidate)

    return domains


def download_blocklist(source_url: str, timeout: int = 30) -> str | None:
    try:
        response = requests.get(source_url, timeout=timeout)
        response.raise_for_status()
        return response.text
    except requests.RequestException as exc:
        log.warning("Failed to download %s: %s", source_url, exc)
        return None


# ---------------------------------------------------------------------------
# Categories
# ---------------------------------------------------------------------------

CATEGORY_LABELS = {
    "general": "Ads, tracking and telemetry protection",
    "scam": "Fake and scam domain protection",
    "adult": "Adult-content protection list",
    "gambling": "Gambling protection list",
    "piracy": "Piracy and illegal streaming protection",
    "threat": "Threat intelligence feed",
    "url shortener": "URL shortener protection list",
    "social media": "Social media protection list",
    "abused tld": "Abused TLD protection list",
}

# Matched against the list's file name (e.g. "anti.piracy.txt"), not the whole URL.
FILENAME_CATEGORY_RULES = (
    ("fake", "scam"),
    ("porn", "adult"),
    ("nsfw", "adult"),
    ("gambling", "gambling"),
    ("piracy", "piracy"),
    ("tif", "threat"),
    ("urlshortener", "url shortener"),
    ("social", "social media"),
    ("spam-tlds", "abused tld"),
)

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


def classify_source(entry_or_url) -> tuple[str, str]:
    """
    Return (category, label) for a blocklist source.

    An explicit "category" in sources.json wins. Otherwise the category is
    inferred from the list's file name, using whole dot/dash separated words
    so that, for example, "notifications.txt" is not mistaken for "tif".
    """
    if isinstance(entry_or_url, dict):
        explicit = str(entry_or_url.get("category", "")).strip().lower()
        url = entry_or_url.get("source", "")
        if explicit:
            return explicit, CATEGORY_LABELS.get(explicit, "SafeConnect protection list")
    else:
        url = entry_or_url

    filename = urlparse(str(url).strip().lower()).path.rsplit("/", 1)[-1]
    words = set(re.split(r"[.\-_]", filename))
    stem = filename.rsplit(".", 1)[0]

    for keyword, category in FILENAME_CATEGORY_RULES:
        if keyword in words or stem == keyword or stem.startswith(keyword):
            return category, CATEGORY_LABELS[category]

    if stem in {"pro", "pro.plus", "multi", "light", "ultimate"}:
        return "general", CATEGORY_LABELS["general"]

    return "general", "SafeConnect protection list"


# Backwards-compatible name used in earlier phases.
classify_source_url = classify_source


def should_replace_category(existing_category: str, new_category: str) -> bool:
    return CATEGORY_PRIORITY.get(new_category, 0) > CATEGORY_PRIORITY.get(existing_category, 0)


# ---------------------------------------------------------------------------
# Building the effective blocklist
# ---------------------------------------------------------------------------

def build_effective_blocked_domain_metadata() -> tuple[dict[str, dict], list[str]]:
    """
    Build the final blocked domain metadata from enabled blocklists, removing
    whitelisted domains (and their subdomains).

    Returns (domain_metadata, notices).
    """
    notices = []
    domain_metadata: dict[str, dict] = {}

    enabled_sources = [b for b in load_blocklist_sources() if b.get("enabled")]
    whitelist = get_enabled_whitelist()

    for entry in enabled_sources:
        source = entry.get("source", "").strip()
        if not source:
            continue

        text = download_blocklist(source)
        if text is None:
            notices.append(f"Failed to download: {source}")
            continue

        domains = extract_domains_from_text(text)
        category, label = classify_source(entry)
        log.info("Loaded %d domains from %s (%s)", len(domains), source, category)

        for domain in domains:
            if whitelist and is_whitelisted(domain, whitelist):
                continue

            existing = domain_metadata.get(domain)
            if existing is None or should_replace_category(existing.get("category", "general"), category):
                domain_metadata[domain] = {
                    "category": category,
                    "source": label,
                    "source_url": source,
                }

        notices.append(f"Loaded {len(domains)} domains from {source}")

    if whitelist:
        notices.append(f"Applied {len(whitelist)} whitelist overrides")

    return domain_metadata, notices


def save_active_blocked_domains(domain_metadata: dict[str, dict], whitelist: set[str] | None = None) -> None:
    """Save the effective blocked domains for the log parser to use."""
    payload = {
        "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "domain_count": len(domain_metadata),
        "whitelist": sorted(whitelist or []),
        "domains": domain_metadata,
    }
    # No indentation: this file can hold hundreds of thousands of entries.
    write_json_atomic(ACTIVE_BLOCKED_DOMAINS_PATH, payload, indent=None)


def generate_dnsmasq_config(domains, whitelist: set[str] | None = None) -> str:
    """Generate dnsmasq config lines for blocked domains."""
    lines = [
        "# SafeConnect-Pi generated blocklist",
        f"# Generated: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
        "# Mode: filtering",
        "",
    ]

    for domain in sorted(domains):
        lines.append(f"address=/{domain}/0.0.0.0")
        lines.append(f"address=/{domain}/::")

    if whitelist:
        lines.append("")
        lines.append("# Whitelist: always resolve these normally, even if a parent domain is blocked")
        for domain in sorted(whitelist):
            lines.append(f"server=/{domain}/#")

    lines.append("")
    return "\n".join(lines)


def generate_monitoring_dnsmasq_config() -> str:
    """Generate a no-op dnsmasq config for monitoring mode."""
    return "\n".join([
        "# SafeConnect-Pi generated blocklist",
        f"# Generated: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
        "# Mode: monitoring",
        "# Live DNS blocking disabled in monitoring mode.",
        "",
    ])


def write_filtering_blocklist(domains, whitelist: set[str] | None = None) -> Path:
    ensure_generated_dir()
    write_text_atomic(FILTERING_CONFIG_PATH, generate_dnsmasq_config(domains, whitelist))
    return FILTERING_CONFIG_PATH


def apply_blocklist_configuration() -> dict:
    """
    Download the enabled lists and write the prepared filtering config.
    Does not touch the live dnsmasq config; see deploy_current_mode_configuration().
    """
    try:
        with deployment_lock():
            domain_metadata, notices = build_effective_blocked_domain_metadata()
            whitelist = get_enabled_whitelist()

            loaded_sources = [n for n in notices if n.startswith("Loaded ")]
            failed_sources = [n for n in notices if n.startswith("Failed to download:")]

            enabled_count = sum(1 for b in load_blocklist_sources() if b.get("enabled"))
            if enabled_count and not loaded_sources:
                raise RuntimeError("No blocklist could be downloaded; keeping the current configuration.")

            save_active_blocked_domains(domain_metadata, whitelist)
            output_file = write_filtering_blocklist(domain_metadata.keys(), whitelist)

        return {
            "success": True,
            "domain_count": len(domain_metadata),
            "output_file": str(output_file),
            "notices": notices,
            "loaded_count": len(loaded_sources),
            "failed_count": len(failed_sources),
            "whitelist_count": len(whitelist),
            "failed_sources": failed_sources,
            "mode": load_system_mode(),
        }
    except Exception as exc:  # reported to the dashboard / updater
        log.exception("Blocklist generation failed")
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


# ---------------------------------------------------------------------------
# SafeSearch
# ---------------------------------------------------------------------------

def default_safesearch_state() -> dict:
    return {
        "enabled": False,
        "google": {"enabled": True},
        "youtube": {"enabled": True, "level": "moderate"},
        "updated_at": None,
    }


def load_safesearch_state() -> dict:
    data = read_json(SAFESEARCH_STATE_PATH, default=None)
    if not isinstance(data, dict):
        return default_safesearch_state()

    google = data.get("google") if isinstance(data.get("google"), dict) else {}
    youtube = data.get("youtube") if isinstance(data.get("youtube"), dict) else {}

    level = str(youtube.get("level", "moderate")).strip().lower()
    if level not in YOUTUBE_SAFESEARCH_LEVELS:
        level = "moderate"

    return {
        "enabled": bool(data.get("enabled", False)),
        "google": {"enabled": bool(google.get("enabled", True))},
        "youtube": {"enabled": bool(youtube.get("enabled", True)), "level": level},
        "updated_at": data.get("updated_at"),
    }


def save_safesearch_state(state: dict) -> None:
    state["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    write_json_atomic(SAFESEARCH_STATE_PATH, state)


def resolve_target_ips(hostname: str, record_type: str = "A") -> list[str]:
    """Resolve A or AAAA records for a hostname using dig."""
    try:
        result = subprocess.run(
            ["dig", "+short", record_type, hostname],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return []

    if result.returncode != 0:
        return []

    pattern = r"(?:\d{1,3}\.){3}\d{1,3}" if record_type == "A" else r"[0-9a-fA-F:]*:[0-9a-fA-F:]+"
    ips = {line.strip() for line in result.stdout.splitlines() if re.fullmatch(pattern, line.strip())}
    return sorted(ips)


def _safesearch_lines(label: str, target: str, domains) -> list[str]:
    lines = [f"# --- {label} (via {target}) ---"]
    ipv4 = resolve_target_ips(target, "A")
    ipv6 = resolve_target_ips(target, "AAAA")

    if not ipv4:
        lines.append(f"# Warning: could not resolve {target}")
        lines.append("")
        return lines

    # host-record matches these exact names only, so other subdomains (for
    # example mail.google.com) keep resolving normally. An IPv6 address is
    # always included, otherwise AAAA lookups are forwarded upstream and
    # IPv6-capable devices bypass SafeSearch. "::" is used if the target has
    # no IPv6 address, which makes those devices fall back to IPv4.
    ipv6_value = ipv6[0] if ipv6 else "::"
    lines.append(f"host-record={','.join(domains)},{ipv4[0]},{ipv6_value}")
    lines.append("")
    return lines


def generate_safesearch_dnsmasq_config(state: dict) -> str:
    lines = [
        "# SafeConnect-Pi generated SafeSearch policy",
        f"# Generated: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
    ]

    if not state.get("enabled", False):
        lines.extend(["# SafeSearch: disabled", ""])
        return "\n".join(lines)

    lines.extend(["# SafeSearch: enabled", ""])

    if state.get("google", {}).get("enabled", True):
        lines.extend(_safesearch_lines("Google SafeSearch", "forcesafesearch.google.com", GOOGLE_SAFESEARCH_DOMAINS))

    youtube = state.get("youtube", {})
    if youtube.get("enabled", True):
        level = youtube.get("level", "moderate")
        target = "restrict.youtube.com" if level == "strict" else "restrictmoderate.youtube.com"
        lines.extend(_safesearch_lines(f"YouTube Restricted Mode ({level})", target, YOUTUBE_RESTRICTED_DOMAINS))

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Deployment
# ---------------------------------------------------------------------------

def check_config_syntax(path: Path) -> dict:
    """
    Syntax-check one generated file on its own, without root and without
    touching the live configuration.
    """
    if not Path(DNSMASQ_BIN).exists():
        return {"success": True, "message": "dnsmasq not installed; syntax check skipped."}

    try:
        result = subprocess.run(
            [DNSMASQ_BIN, "--test", f"--conf-file={path}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"success": False, "message": f"Could not run dnsmasq syntax check: {exc}"}

    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        return {"success": False, "message": f"Generated config failed dnsmasq syntax check: {detail}"}

    return {"success": True, "message": "Syntax OK"}


def _run_privileged(args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    """Run one of the commands allowed by the restricted sudoers rules."""
    return subprocess.run(
        ["sudo", "-n", *args],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _install_live_files() -> dict:
    for generated, live in (
        (GENERATED_BLOCKLIST_PATH, LIVE_DNSMASQ_BLOCKLIST_PATH),
        (GENERATED_SAFESEARCH_PATH, LIVE_DNSMASQ_SAFESEARCH_PATH),
    ):
        result = _run_privileged(["cp", str(generated), str(live)])
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            return {"success": False, "message": f"Could not copy {generated.name} to {live}: {detail}"}

    return {"success": True, "message": "Copied"}


def _test_live_config() -> dict:
    result = _run_privileged(["dnsmasq", "--test"])
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        return {"success": False, "message": f"dnsmasq validation failed: {detail}"}
    return {"success": True, "message": "OK"}


def _restore_last_good() -> str:
    """Put the last accepted config back in place (without restarting dnsmasq)."""
    blocklist = (
        LAST_GOOD_BLOCKLIST_PATH.read_text(encoding="utf-8")
        if LAST_GOOD_BLOCKLIST_PATH.exists()
        else generate_monitoring_dnsmasq_config()
    )
    safesearch = (
        LAST_GOOD_SAFESEARCH_PATH.read_text(encoding="utf-8")
        if LAST_GOOD_SAFESEARCH_PATH.exists()
        else generate_safesearch_dnsmasq_config({"enabled": False})
    )

    write_text_atomic(GENERATED_BLOCKLIST_PATH, blocklist)
    write_text_atomic(GENERATED_SAFESEARCH_PATH, safesearch)

    restored = _install_live_files()
    if restored["success"]:
        return "The previous working configuration was restored."
    return f"Restoring the previous configuration also failed: {restored['message']}"


def deploy_current_mode_configuration() -> dict:
    """
    Deploy the blocklist for the current mode plus the SafeSearch policy.

    The new files are syntax-checked first, then installed and tested as part
    of the full dnsmasq configuration. dnsmasq is only restarted if the test
    passes; otherwise the last known-good files are restored.
    """
    try:
        with deployment_lock():
            ensure_generated_dir()
            mode = load_system_mode()

            if mode == "monitoring":
                blocklist_text = generate_monitoring_dnsmasq_config()
            else:
                if not FILTERING_CONFIG_PATH.exists():
                    return {
                        "success": False,
                        "message": "Filtering config not prepared. Please apply configuration first.",
                    }
                blocklist_text = FILTERING_CONFIG_PATH.read_text(encoding="utf-8")

            safesearch_text = generate_safesearch_dnsmasq_config(load_safesearch_state())

            # 1. Check each new file on its own before anything goes live.
            candidate_blocklist = GENERATED_DIR / "candidate_blocklist.conf"
            candidate_safesearch = GENERATED_DIR / "candidate_safesearch.conf"
            write_text_atomic(candidate_blocklist, blocklist_text)
            write_text_atomic(candidate_safesearch, safesearch_text)

            for candidate in (candidate_blocklist, candidate_safesearch):
                check = check_config_syntax(candidate)
                if not check["success"]:
                    return check

            # 2. Install and test the full live configuration.
            write_text_atomic(GENERATED_BLOCKLIST_PATH, blocklist_text)
            write_text_atomic(GENERATED_SAFESEARCH_PATH, safesearch_text)

            installed = _install_live_files()
            if not installed["success"]:
                return {"success": False, "message": f"{installed['message']} {_restore_last_good()}"}

            tested = _test_live_config()
            if not tested["success"]:
                return {"success": False, "message": f"{tested['message']} {_restore_last_good()}"}

            # 3. Restart dnsmasq with the tested configuration.
            restart = _run_privileged(["systemctl", "restart", "dnsmasq"])
            if restart.returncode != 0:
                detail = (restart.stderr or restart.stdout).strip()
                return {"success": False, "message": f"dnsmasq restart failed: {detail} {_restore_last_good()}"}

            write_text_atomic(LAST_GOOD_BLOCKLIST_PATH, blocklist_text)
            write_text_atomic(LAST_GOOD_SAFESEARCH_PATH, safesearch_text)

            return {"success": True, "message": "Configuration applied and dnsmasq restarted successfully."}

    except Exception as exc:
        log.exception("Deployment failed")
        return {"success": False, "message": f"Deployment error: {exc}"}


# ---------------------------------------------------------------------------
# Deployment status
# ---------------------------------------------------------------------------

def write_deployment_status(status, domain_count=0, message=""):
    """Persist the latest deployment status for the dashboard."""
    write_json_atomic(DEPLOYMENT_STATUS_PATH, {
        "last_applied": datetime.now().isoformat(timespec="seconds"),
        "status": status,  # success / warning / failed
        "domain_count": domain_count,
        "message": message,
    })


def read_deployment_status():
    if not DEPLOYMENT_STATUS_PATH.exists():
        return {
            "last_applied": None,
            "status": "unknown",
            "domain_count": 0,
            "message": "No deployment has been recorded yet.",
        }

    data = read_json(DEPLOYMENT_STATUS_PATH, default=None)
    if not isinstance(data, dict):
        return {
            "last_applied": None,
            "status": "failed",
            "domain_count": 0,
            "message": "Deployment status file could not be read.",
        }
    return data
