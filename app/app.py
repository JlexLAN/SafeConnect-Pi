from flask import Flask, jsonify, render_template, g
from flask import request, redirect, url_for, flash, session
from pathlib import Path
from functools import wraps
from werkzeug.security import check_password_hash
from blocklist_manager import (
    load_blocklist_sources, 
    load_whitelist_entries,
    toggle_whitelist_entry,
    toggle_blocklist_entry,
    remove_whitelist_entry,
    remove_blocklist_entry,
    add_whitelist_entry,
    add_blocklist_entry,
    apply_blocklist_configuration,
    write_deployment_status,
    read_deployment_status,
    deploy_current_mode_configuration,
    load_safesearch_state,
    save_safesearch_state,
    clear_blocklist_pending_updates
)
import sqlite3
import json
import os
import copy
from datetime import datetime, timedelta, timezone
import socket


DB_PATH = os.environ.get("SAFECONNECT_DB", "data/dns_logs.db")

app = Flask(
    __name__,
    template_folder="../templates",
    static_folder="../static"
)
app.secret_key = os.environ.get("SAFECONNECT_SECRET_KEY", "safeconnect-dev-key")
#secret = os.environ.get("SAFECONNECT_SECRET_KEY")
#if not secret:
#    raise RuntimeError("SAFECONNECT_SECRET_KEY environment variable is not set")
#app.secret_key = secret

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

AUTH_PATH = Path("data/auth.json")
SESSION_TIMEOUT = timedelta(minutes=15)
SYSTEM_MODE_PATH = Path("data/system_mode.json")
DEFAULT_SYSTEM_MODE = "filtering"
VALID_SYSTEM_MODES = {"filtering", "monitoring"}
TOP_DOMAINS_RESET_PATH = Path("data/top_domains_reset.json")
DEVICE_ALIASES_PATH = Path("data/device_aliases.json")

SESSION_ACTIVITY_EXEMPT_ENDPOINTS = {
    "stats",
    "recent",
    "recent_blocked",
    "top_domains",
    "devices",
    "notices",
}

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'"
    )
    return response


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row

        # Safe improvement (does not change behaviour)
        g.db.execute("PRAGMA journal_mode=WAL;")
        g.db.execute("PRAGMA synchronous=NORMAL;")

    return g.db



@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()

@app.context_processor
def inject_user():
    return {
        "logged_in_user": session.get("username")
    }

@app.before_request
def check_session_timeout():
    if not session.get("logged_in"):
        return

    now = datetime.now(timezone.utc)
    last_activity = session.get("last_activity")

    if last_activity:
        last_activity = datetime.fromisoformat(last_activity)

        if now - last_activity > SESSION_TIMEOUT:
            session.clear()

            if request.endpoint in SESSION_ACTIVITY_EXEMPT_ENDPOINTS:
                return jsonify({"error": "session_expired"}), 401

            return redirect(url_for("login"))

    if request.endpoint not in SESSION_ACTIVITY_EXEMPT_ENDPOINTS:
        session["last_activity"] = now.isoformat()



def ensure_database():
    """Create the DNS event database schema without inserting development test data."""
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS dns_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        client_ip TEXT,
        query_type TEXT,
        domain TEXT,
        action TEXT,
        response_ip TEXT,
        block_category TEXT,
        block_reason TEXT
    )
    """)

    conn.commit()
    conn.close()

def ensure_system_mode_file():
    """Ensure the system mode file exists with a safe default."""
    SYSTEM_MODE_PATH.parent.mkdir(parents=True, exist_ok=True)

    if not SYSTEM_MODE_PATH.exists():
        with SYSTEM_MODE_PATH.open("w", encoding="utf-8") as f:
            json.dump({"mode": DEFAULT_SYSTEM_MODE}, f, indent=2)


def load_system_mode():
    """Load the current system mode from local JSON config."""
    ensure_system_mode_file()

    try:
        with SYSTEM_MODE_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)

        mode = str(data.get("mode", DEFAULT_SYSTEM_MODE)).strip().lower()
        if mode not in VALID_SYSTEM_MODES:
            return DEFAULT_SYSTEM_MODE

        return mode

    except (OSError, json.JSONDecodeError):
        return DEFAULT_SYSTEM_MODE
    
def save_system_mode(mode):
    """Persist the system mode safely to JSON."""
    ensure_system_mode_file()

    if mode not in VALID_SYSTEM_MODES:
        return False

    try:
        with SYSTEM_MODE_PATH.open("w", encoding="utf-8") as f:
            json.dump({"mode": mode}, f, indent=2)
        return True

    except OSError:
        return False

    #Is this dead code block?
def parse_syslog_timestamp(ts: str):
    """
    Convert timestamps like 'Mar 20 11:13:39' into a datetime object
    using the current year. Returns None if parsing fails.
    """
    try:
        year = datetime.now().year
        return datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")
    except Exception:
        return None

LAN_CLIENT_PREFIX = "192.168.0."

def is_lan_client(ip):
    """Return True only for local household LAN clients."""
    return bool(ip) and ip.startswith(LAN_CLIENT_PREFIX)


def get_active_devices(window_minutes=15):
    conn = get_db()

    activity_cutoff = datetime.now() - timedelta(minutes=window_minutes)
    today_cutoff = get_today_cutoff()

    rows = conn.execute("""
        SELECT client_ip,
               MAX(id) AS last_event_id,
               COUNT(*) AS total_queries
        FROM dns_events
        WHERE client_ip IS NOT NULL
          AND client_ip != ''
          AND client_ip != '127.0.0.1'
	  AND client_ip LIKE ?
        GROUP BY client_ip
        ORDER BY total_queries DESC
    """, (LAN_CLIENT_PREFIX + "%",)).fetchall()

    devices = []

    for r in rows:
        last_event = conn.execute("""
            SELECT timestamp
            FROM dns_events
            WHERE id = ?
        """, (r["last_event_id"],)).fetchone()

        if not last_event:
            continue

        last_seen_ts = parse_syslog_timestamp(last_event["timestamp"])

        # Skip devices not active recently
        if last_seen_ts and last_seen_ts < activity_cutoff:
            continue

        ip = r["client_ip"]

        # 🔹 Calculate blocked TODAY for this device
        blocked_rows = conn.execute("""
            SELECT timestamp, domain
            FROM dns_events
            WHERE action='blocked'
              AND client_ip = ?
            ORDER BY id DESC
            LIMIT 2000
        """, (ip,)).fetchall()

        blocked_today = 0

        for br in blocked_rows:
            ts = parse_syslog_timestamp(br["timestamp"])

            if not ts:
                continue

            if ts < today_cutoff:
                break  # stop early (sorted DESC)

            if is_noise_domain(br["domain"]):
                continue

            blocked_today += 1

        devices.append({
            "client_ip": ip,
            "hostname": get_device_name(ip),
            "blocked_queries": blocked_today
        })

    return devices


#def get_active_devices(window_minutes=15):
    #conn = get_db()

   # rows = conn.execute("""
   #     SELECT client_ip,
   #            COUNT(*) AS total_queries,
    #           SUM(CASE WHEN action='blocked' THEN 1 ELSE 0 END) AS blocked_queries
   #     FROM (
   #         SELECT * FROM dns_events
   #         ORDER BY id DESC
    #        LIMIT 200
   #     )
   #     WHERE client_ip IS NOT NULL
   #       AND client_ip != ''
    #      AND client_ip != '127.0.0.1'
   #     GROUP BY client_ip
    #    ORDER BY total_queries DESC
   # """).fetchall()

   # devices = []

   # for r in rows:
   #     ip = r["client_ip"]
#
   #     devices.append({
   #         "client_ip": ip,
   #         "hostname": get_device_name(ip),
   #         "blocked_queries": r["blocked_queries"] or 0
   #     })

   # return devices 


def load_device_aliases():
    """
    Load local friendly device names for Active Network Devices.

    This is intentionally manual because SafeConnect-Pi is not the DHCP server,
    so automatic hostname discovery is unreliable on a home router network.
    """
    try:
        with open(DEVICE_ALIASES_PATH, "r", encoding="utf-8") as f:
            aliases = json.load(f)

        if isinstance(aliases, dict):
            return aliases

    except Exception:
        pass

    return {}


def get_top_domains_reset_time():
    """Return the manual reset time for DNS Activity Overview, if set."""
    if not TOP_DOMAINS_RESET_PATH.exists():
        return None

    try:
        with TOP_DOMAINS_RESET_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)

        reset_at = data.get("reset_at")
        if not reset_at:
            return None

        return datetime.fromisoformat(reset_at)

    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return None


def get_top_domains_cutoff():
    """Use today's midnight unless the DNS overview was reset later."""
    today_cutoff = get_today_cutoff()
    reset_time = get_top_domains_reset_time()

    if reset_time and reset_time > today_cutoff:
        return reset_time

    return today_cutoff

def get_today_cutoff():
    """Return today's local midnight as a datetime object."""
    now = datetime.now()
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def get_device_name(ip: str) -> str:
    """
    Return a friendly device name if one is known.
    Falls back to reverse DNS, then '--'.
    """
    aliases = load_device_aliases()
    if ip in aliases:
        return aliases[ip]

    return resolve_hostname(ip)

def resolve_hostname(ip: str) -> str:
    """
    Best-effort reverse lookup for a client IP.
    Returns '--' if the hostname cannot be resolved.
    """
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except Exception:
        return "--"

def get_system_notices():
    conn = get_db()

    latest_event = conn.execute("""
        SELECT timestamp
        FROM dns_events
        ORDER BY id DESC
        LIMIT 1
    """).fetchone()

    try:
        blocklists = load_blocklist_sources()
        enabled_count = sum(1 for item in blocklists if item.get("enabled"))
    except Exception:
        enabled_count = 0

    current_mode = load_system_mode()

    if current_mode == "monitoring":
        system_status = "Monitoring active"
    else:
        system_status = "Filtering active"

    try:
        deployment_status = read_deployment_status() or {}
        blocked_domains = deployment_status.get("domain_count", 0)
    except Exception:
        blocked_domains = 0

    if latest_event and latest_event["timestamp"]:
        try:
            dt = datetime.fromisoformat(latest_event["timestamp"])
            last_update = dt.strftime("%H:%M:%S • %d %b %Y")
        except Exception:
            last_update = latest_event["timestamp"]
    else:
        last_update = "--"

    return {
        "system_status": system_status,
        "last_update": last_update,
        "protection_lists": f"{enabled_count} enabled | {blocked_domains:,} domains blocked"
    }

NOISE_PATTERNS_PATH = Path("data/noise_patterns.json")

def load_noise_patterns() -> list:
    """Load noise filter patterns from JSON file."""
    if not NOISE_PATTERNS_PATH.exists():
        return []
    try:
        with NOISE_PATTERNS_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return []

# Cached at startup — call reload_noise_patterns() to refresh
NOISE_PATTERNS = load_noise_patterns()

def reload_noise_patterns():
    """Reload noise patterns from disk into the global cache."""
    global NOISE_PATTERNS
    NOISE_PATTERNS = load_noise_patterns()

def is_noise_domain(domain: str) -> bool:
    if not domain:
        return False
    domain = domain.lower().strip()
    return any(pattern in domain for pattern in NOISE_PATTERNS)

def load_auth_config():
    if not AUTH_PATH.exists():
        return None

    try:
        with AUTH_PATH.open("r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None
    
def login_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapped_view


# Note ----No brute-force protection on /login------- #

@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("dashboard"))

    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        auth_config = load_auth_config()

        if not auth_config:
            error = "Authentication configuration is missing."
        else:
            stored_username = auth_config.get("username", "")
            stored_password_hash = auth_config.get("password_hash", "")

            if username == stored_username and check_password_hash(stored_password_hash, password):
                session["logged_in"] = True
                session["username"] = username
                session["last_activity"] = datetime.now(timezone.utc).isoformat()
                return redirect(url_for("dashboard"))
            else:
                error = "Invalid username or password."

    return render_template("login.html", error=error)



# Main Dashboard @routes and functions \/

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def home():
    return redirect(url_for("dashboard"))

@app.route("/admin/reset-dns-overview", methods=["POST"])
@login_required
def reset_dns_overview():
    try:
        TOP_DOMAINS_RESET_PATH.parent.mkdir(parents=True, exist_ok=True)

        with TOP_DOMAINS_RESET_PATH.open("w", encoding="utf-8") as f:
            json.dump(
                {"reset_at": datetime.now().isoformat(timespec="seconds")},
                f,
                indent=2
            )

        return jsonify({
            "success": True,
            "message": "DNS Activity Overview reset successfully."
        })

    except Exception as e:
        return jsonify({
            "success": False,
            "message": str(e)
        }), 500


@app.route("/stats")
@login_required
def stats():
    conn = get_db()

    total = conn.execute(
        "SELECT COUNT(*) AS count FROM dns_events WHERE client_ip LIKE ?",
	(LAN_CLIENT_PREFIX + "%",)
    ).fetchone()["count"]
    
    cutoff = get_today_cutoff()

    blocked_rows_24h = conn.execute("""
        SELECT timestamp, domain
        FROM dns_events
        WHERE action='blocked'
	  AND client_ip LIKE ?
        ORDER BY id DESC
        LIMIT 5000
    """, (LAN_CLIENT_PREFIX + "%",)).fetchall()

    blocked = 0

    for r in blocked_rows_24h:
        ts = parse_syslog_timestamp(r["timestamp"])

        if not ts:
            continue

        if ts < cutoff:
            continue

        if is_noise_domain(r["domain"]):
            continue

        blocked += 1

    allowed = conn.execute(
        "SELECT COUNT(*) AS count FROM dns_events WHERE action='allowed' AND client_ip LIKE ?",
	(LAN_CLIENT_PREFIX + "%",)
    ).fetchone()["count"]

    blocked_rows = conn.execute("""
        SELECT domain, COUNT(*) AS hits
        FROM dns_events
        WHERE action='blocked'
	  AND client_ip LIKE ?
        GROUP BY domain
        ORDER BY hits DESC
        LIMIT 50
    """, (LAN_CLIENT_PREFIX + "%",)).fetchall()

    filtered_blocked_rows = [
        r for r in blocked_rows if not is_noise_domain(r["domain"])
    ][:3]

    top_blocked_domains = [
        {"domain": r["domain"], "hits": r["hits"]}
        for r in filtered_blocked_rows
    ]

    return jsonify({
        "total_events": total,
        "allowed": allowed,
        "blocked": blocked,
        "top_blocked_domains": top_blocked_domains
    })


@app.route("/system-mode", methods=["POST"])
@login_required
def update_system_mode():
    data = request.get_json(silent=True) or {}
    mode = str(data.get("mode", "")).strip().lower()

    if mode not in VALID_SYSTEM_MODES:
        return jsonify({"error": "Invalid mode"}), 400

    if not save_system_mode(mode):
        return jsonify({"error": "Failed to save mode"}), 500
    
    deploy_result = deploy_current_mode_configuration()
    if not deploy_result.get("success"):
        return jsonify({
            "error": "Mode saved but deployment failed",
            "mode": mode,
            "details": deploy_result.get("message", "Unknown error")
        }), 500

    return jsonify({
        "mode": mode,
        "message": f"Mode changed to {mode} and applied successfully"
    })

@app.route("/safesearch/toggle", methods=["POST"])
@login_required
def safesearch_toggle():
    enabled = request.form.get("enabled") == "true"

    previous_state = load_safesearch_state()
    new_state = copy.deepcopy(previous_state)
    new_state["enabled"] = enabled

    save_safesearch_state(new_state)

    deployment_result = deploy_current_mode_configuration()

    if not deployment_result.get("success"):
        save_safesearch_state(previous_state)
        flash(
            f"SafeSearch update failed. Previous setting restored: {deployment_result.get('message')}",
            "warning"
        )
    else:
        if enabled:
            flash("SafeSearch enabled successfully.", "success")
        else:
            flash("SafeSearch disabled successfully.", "error")

    return redirect(url_for("blocklists_page"))

def get_base_domain(domain):
    """
    Reduce a full DNS hostname to a readable base domain.

    Examples:
    o195198.ingest.us.sentry.io      -> sentry.io
    settings-win.data.microsoft.com  -> microsoft.com
    p77-sg.tiktokcdn.com             -> tiktokcdn.com
    filters2.adavoid.org             -> adavoid.org

    This is a lightweight local approach for dashboard display only.
    Raw DNS events remain unchanged in SQLite.
    """
    if not domain:
        return domain

    domain = domain.lower().strip().rstrip(".")

    if domain.startswith("www."):
        domain = domain[4:]

    parts = domain.split(".")

    if len(parts) <= 2:
        return domain

    # Common multi-part public suffixes seen in real browsing.
    # This avoids turning example.co.uk into co.uk.
    multipart_suffixes = {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "com.br",
        "com.tr",
        "com.es",
    }

    last_two = ".".join(parts[-2:])
    last_three = ".".join(parts[-3:])

    if last_two in multipart_suffixes and len(parts) >= 3:
        return last_three

    return last_two


def normalize_domain_for_summary(domain):
    """
    Group related DNS subdomains into a more readable parent/service label
    for dashboard summary views only.

    The raw DNS event remains unchanged in SQLite and in Recent Queries.
    """
    if not domain:
        return domain

    domain = domain.lower().strip().rstrip(".")

    service_rules = {
        "youtube.com": [
            "youtube.com",
            "ytimg.com",
            "youtubei.googleapis.com",
            "youtube.googleapis.com",
            "googlevideo.com",
        ],
        "google.com": [
            "google.com",
            "google.es",
            "gstatic.com",
            "googleusercontent.com",
        ],
        "microsoft/office": [
            "office.com",
            "officeapps.live.com",
            "office.net",
            "microsoftonline.com",
            "spo-msedge.net",
        ],
        "openuniv/sharepoint": [
            "openuniv-my.sharepoint.com",
        ],
        "tiktok": [
            "tiktok.com",
            "tiktokv.eu",
            "tiktokcdn-eu.com",
            "tiktokcdn.com",
        ],
        "idealista.com": [
            "idealista.com",
        ],
        "booking.com": [
            "booking.com",
            "bstatic.com",
        ],
        "whatsapp.net": [
            "whatsapp.net",
        ],
        "instagram.com": [
            "instagram.com",
        ],
        "chatgpt.com": [
            "chatgpt.com",
            "openai.com",
        ],
    }

    # First apply known service groupings.
    for label, suffixes in service_rules.items():
        for suffix in suffixes:
            if domain == suffix or domain.endswith("." + suffix):
                return label

    # If no known service rule matches, automatically simplify to base domain.
    return get_base_domain(domain)


@app.route("/top-domains")
@login_required
def top_domains():
    conn = get_db()

    cutoff = get_top_domains_cutoff()

    rows = conn.execute(
        """
        SELECT timestamp, domain
        FROM dns_events
        WHERE domain IS NOT NULL
          AND domain != ''
	  AND client_ip LIKE ?
        ORDER BY id DESC
        LIMIT 5000;
        """,
        (LAN_CLIENT_PREFIX + "%",)
    ).fetchall()

    counts = {}
    
    for r in rows:
        ts = parse_syslog_timestamp(r["timestamp"])

        if not ts:
            continue

        if ts < cutoff:
            continue

        domain = r["domain"]

        if is_noise_domain(domain):
            continue

        summary_domain = normalize_domain_for_summary(domain)
        counts[summary_domain] = counts.get(summary_domain, 0) + 1

    top_items = sorted(
        counts.items(),
        key=lambda item: item[1],
        reverse=True
    )[:15]

    data = [
        {"domain": domain, "hits": hits}
        for domain, hits in top_items
    ]

    return jsonify(data)

def deduplicate_recent_rows(rows):
    """
    Remove duplicate DNS display rows.

    If the same timestamp, client and domain appears as both allowed and blocked,
    keep the blocked event because it is the security-relevant outcome.
    """
    deduped = {}

    for r in rows:
        key = (
            r["timestamp"],
            r["client_ip"],
            r["domain"]
        )

        existing = deduped.get(key)

        if existing is None:
            deduped[key] = r
            continue

        existing_action = str(existing["action"]).lower()
        current_action = str(r["action"]).lower()

        if existing_action != "blocked" and current_action == "blocked":
            deduped[key] = r

    return list(deduped.values())

@app.route("/recent")
@login_required
def recent():
    conn = get_db()
    cutoff = get_today_cutoff()


    rows = conn.execute(
        """
        SELECT id, timestamp, client_ip, domain, action, response_ip, block_category, block_reason
        FROM dns_events
        ORDER BY id DESC
        LIMIT 5000;
        """
    ).fetchall()
    
    filtered_rows = []

    for r in rows:
        ts = parse_syslog_timestamp(r["timestamp"])

        if not ts:
            continue

        if ts < cutoff:
            continue

        if not is_lan_client(r["client_ip"]):
            continue

        if is_noise_domain(r["domain"]):
            continue


        filtered_rows.append(r)

        if len(filtered_rows) >= 1000:
            break
    
    filtered_rows = deduplicate_recent_rows(filtered_rows)


    data = [
        {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "client_ip": r["client_ip"],
            "domain": r["domain"],
            "action": r["action"],
            "response_ip": r["response_ip"],
            "block_category": r["block_category"],
            "block_reason": r["block_reason"],
        }
        for r in filtered_rows
    ]
    return jsonify(data)

@app.route("/recent-blocked")
@login_required
def recent_blocked():
    conn = get_db()
    cutoff = get_today_cutoff()

    rows = conn.execute(
        """
        SELECT id, timestamp, client_ip, domain, action, response_ip, block_category, block_reason
        FROM dns_events
        WHERE action='blocked'
        ORDER BY id DESC
        LIMIT 5000;
        """
    ).fetchall()
    
    filtered_rows = []

    for r in rows:
        ts = parse_syslog_timestamp(r["timestamp"])

        if not ts:
            continue

        if ts < cutoff:
            continue

        if not is_lan_client(r["client_ip"]):
            continue

        if is_noise_domain(r["domain"]):
            continue

        filtered_rows.append(r)

        if len(filtered_rows) >= 1000:
            break

    filtered_rows = deduplicate_recent_rows(filtered_rows)

    data = [
        {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "client_ip": r["client_ip"],
            "domain": r["domain"],
            "action": r["action"],
            "response_ip": r["response_ip"],
            "block_category": r["block_category"],
            "block_reason": r["block_reason"],
        }
        for r in filtered_rows
    ]

    return jsonify(data)

@app.route("/devices")
@login_required
def devices():
    return jsonify({
        "devices": get_active_devices(window_minutes=15)
    })

@app.route("/notices")
@login_required
def notices():
    return jsonify(get_system_notices())

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")

@app.route("/system-mode", methods=["GET"])
@login_required
def get_system_mode():
    return jsonify({"mode": load_system_mode()})

@app.route("/admin/reload-noise", methods=["POST"])
@login_required
def reload_noise():
    reload_noise_patterns()
    return jsonify({"message": f"Noise patterns reloaded. {len(NOISE_PATTERNS)} patterns active."})


# Blocklists and Whitelist routes \/

@app.route("/blocklists")
@login_required
def blocklists_page():
    blocklists = load_blocklist_sources()
    whitelist = load_whitelist_entries()
    deployment_status = read_deployment_status() or {}

    last_applied = deployment_status.get("last_applied")
    if last_applied:
        try:
            dt = datetime.fromisoformat(last_applied)
            deployment_status["last_applied_formatted"] = dt.strftime("%H:%M • %d %b %Y")
        except Exception:
            deployment_status["last_applied_formatted"] = last_applied
    else:
        deployment_status["last_applied_formatted"] = "--"

    safesearch_state = load_safesearch_state()
    
    return render_template(
        "blocklists.html", 
        blocklists=blocklists,
        whitelist=whitelist, 
        deployment_status=deployment_status,
        safesearch_state=safesearch_state
    )

@app.route("/blocklist/toggle", methods=["POST"])
@login_required
def blocklist_toggle():
    source = request.form.get("source", "").strip()

    if source:
        toggle_blocklist_entry(source)

    return redirect(url_for("blocklists_page"))

@app.route("/blocklist/add", methods=["POST"])
@login_required
def blocklist_add():
    source = request.form.get("source", "").strip()


    if not source:
        flash("Please enter a blocklist URL before adding it.", "error")

    elif add_blocklist_entry(source):
        flash("Blocklist source added successfully.", "success")

    else:
        flash(
            "Invalid, duplicate, unreachable, or unsupported blocklist URL. "
            "Only reachable HTTP/HTTPS sources are accepted.",
            "error"
        )

    return redirect(url_for("blocklists_page"))

@app.route("/blocklist/remove", methods=["POST"])
@login_required
def blocklist_remove():
    source = request.form.get("source", "").strip()

    if source:
        remove_blocklist_entry(source)

    return redirect(url_for("blocklists_page"))

@app.route("/blocklists/apply", methods=["POST"])
@login_required
def blocklists_apply():
    result = apply_blocklist_configuration()

    # If generation failed → stop immediately
    if not result.get("success"):
        write_deployment_status(
            status="failed",
            domain_count=0,
            message=f"Configuration update failed. {result.get('error', 'Unknown error.')}"
        )
        flash(
            f"Configuration update failed. {result.get('error', 'Unknown error.')}",
            "error"
        )
        return redirect(url_for("blocklists_page"))

    # Generation succeeded → deploy according to the current mode
    deployment_result = deploy_current_mode_configuration()

    # Deployment failed
    if not deployment_result.get("success"):
        write_deployment_status(
            status="warning",
            domain_count=result.get("domain_count", 0),
            message=f"Configuration generated, but deployment failed: {deployment_result.get('message')}"
        )
        flash(
            f"Configuration generated, but deployment failed: {deployment_result.get('message')}",
            "warning"
        )
    else:
        # Full success
        clear_blocklist_pending_updates()

        write_deployment_status(
            status="success",
            domain_count=result.get("domain_count", 0),
            message="Configuration applied successfully."
        )
        flash(
            f"Configuration applied successfully. "
            f"{result['domain_count']:,} domains blocked. "
            f"{result['loaded_count']} source(s) loaded. "
            f"{result['failed_count']} source(s) failed.",
            "success"
        )

    # Still show source warnings if they exist
    if result["failed_count"] > 0:
        flash(
            f"{result['failed_count']} source(s) failed during update.",
            "warning"
        )

        for failed in result.get("failed_sources", []):
            flash(failed, "warning-detail")

    return redirect(url_for("blocklists_page"))


@app.route("/whitelist/toggle", methods=["POST"])
@login_required
def whitelist_toggle():
    entry_id = request.form.get("entry_id", "").strip()

    if entry_id:
        toggle_whitelist_entry(entry_id)

    return redirect(url_for("blocklists_page"))

@app.route("/whitelist/add", methods=["POST"])
@login_required
def whitelist_add():
    domain = request.form.get("domain", "").strip()

    if not domain:
        flash("Please enter a domain before adding it to the whitelist.", "error")
    elif add_whitelist_entry(domain):
        flash("Whitelist domain added successfully.", "success")
    else:
        flash("Invalid domain, duplicate entry, or unsupported whitelist value.", "error")

    return redirect(url_for("blocklists_page"))


@app.route("/whitelist/remove", methods=["POST"])
@login_required
def whitelist_remove():
    entry_id = request.form.get("entry_id", "").strip()

    if entry_id:
        remove_whitelist_entry(entry_id)

    return redirect(url_for("blocklists_page"))

print(app.url_map)

if __name__ == "__main__":
    ensure_database()
    app.run(host="0.0.0.0", port=5000)
