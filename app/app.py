"""
SafeConnect-Pi Flask dashboard.

Run with gunicorn (recommended):
    gunicorn --workers 1 --threads 4 --bind 0.0.0.0:5000 wsgi:app

or for development:
    python -m app.app
"""
from __future__ import annotations

import copy
import hmac
import logging
import os
import secrets
import socket
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

# Allow `python app/app.py` as well as `python -m app.app` and `wsgi:app`.
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.blocklist_manager import (  # noqa: E402
    add_blocklist_entry,
    add_whitelist_entry,
    apply_blocklist_configuration,
    clear_blocklist_pending_updates,
    deploy_current_mode_configuration,
    load_blocklist_sources,
    load_safesearch_state,
    load_whitelist_entries,
    read_deployment_status,
    remove_blocklist_entry,
    remove_whitelist_entry,
    save_safesearch_state,
    toggle_blocklist_entry,
    toggle_whitelist_entry,
    write_deployment_status,
)
from app.common import (  # noqa: E402
    DATA_DIR,
    DB_PATH,
    VALID_SYSTEM_MODES,
    connect_db,
    get_lan_networks,
    init_db,
    is_lan_client,
    load_system_mode,
    read_json,
    save_system_mode,
    to_iso,
    write_json_atomic,
)

log = logging.getLogger(__name__)

AUTH_PATH = DATA_DIR / "auth.json"
SECRET_KEY_PATH = DATA_DIR / "secret_key"
TOP_DOMAINS_RESET_PATH = DATA_DIR / "top_domains_reset.json"
DEVICE_ALIASES_PATH = DATA_DIR / "device_aliases.json"
NOISE_PATTERNS_PATH = DATA_DIR / "noise_patterns.json"

SESSION_TIMEOUT = timedelta(minutes=15)
DEVICE_ACTIVE_WINDOW_MINUTES = 15
RECENT_LIMIT = 1000

# Login throttling: after MAX_LOGIN_FAILURES failures from one address within
# LOGIN_WINDOW, further attempts from that address are refused until the
# window has passed.
MAX_LOGIN_FAILURES = 5
LOGIN_WINDOW = timedelta(minutes=15)

# Polling endpoints do not count as user activity for the session timeout.
SESSION_ACTIVITY_EXEMPT_ENDPOINTS = {
    "stats",
    "recent",
    "recent_blocked",
    "top_domains",
    "devices",
    "notices",
    "get_system_mode",
}

# Endpoints that return JSON: unauthenticated requests get 401, not a redirect.
JSON_ENDPOINTS = SESSION_ACTIVITY_EXEMPT_ENDPOINTS | {
    "update_system_mode",
    "reset_dns_overview",
    "reload_noise",
}


# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

def load_secret_key() -> str:
    """
    Use SAFECONNECT_SECRET_KEY if set. Otherwise create a random key once and
    keep it in data/secret_key (readable only by the service user). There is
    deliberately no built-in default, because a key published in the source
    code would let anyone forge a logged-in session.
    """
    env_key = os.environ.get("SAFECONNECT_SECRET_KEY")
    if env_key:
        return env_key

    try:
        key = SECRET_KEY_PATH.read_text(encoding="utf-8").strip()
        if key:
            return key
    except OSError:
        pass

    SECRET_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_hex(32)
    fd = os.open(SECRET_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key)
    return key


app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
)
app.secret_key = load_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Set SAFECONNECT_HTTPS=1 when the dashboard is served over HTTPS.
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SAFECONNECT_HTTPS") == "1"


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )
    return response


def get_db():
    if "db" not in g:
        g.db = connect_db(DB_PATH)
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def ensure_database():
    """Create or upgrade the DNS event database (same schema as the parser)."""
    conn = connect_db(DB_PATH)
    try:
        init_db(conn)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# CSRF protection
# ---------------------------------------------------------------------------

def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_template_globals():
    return {
        "logged_in_user": session.get("username"),
        "csrf_token": get_csrf_token,
    }


@app.before_request
def check_csrf():
    """Every state-changing request must carry the session's CSRF token."""
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None

    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")

    if not expected or not hmac.compare_digest(str(sent), str(expected)):
        if request.endpoint in JSON_ENDPOINTS:
            return jsonify({"error": "csrf_failed"}), 400
        if request.endpoint == "login":
            return render_template("login.html", error="Your session expired. Please try again."), 400
        abort(400, description="Invalid or missing CSRF token. Reload the page and try again.")

    return None


# ---------------------------------------------------------------------------
# Sessions and login
# ---------------------------------------------------------------------------

@app.before_request
def check_session_timeout():
    if not session.get("logged_in"):
        return None

    now = datetime.now(timezone.utc)
    last_activity = session.get("last_activity")

    if last_activity:
        try:
            last = datetime.fromisoformat(last_activity)
        except ValueError:
            last = None

        if last is None or now - last > SESSION_TIMEOUT:
            session.clear()
            if request.endpoint in JSON_ENDPOINTS:
                return jsonify({"error": "session_expired"}), 401
            return redirect(url_for("login"))

    if request.endpoint not in SESSION_ACTIVITY_EXEMPT_ENDPOINTS:
        session["last_activity"] = now.isoformat()

    return None


def login_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if not session.get("logged_in"):
            if request.endpoint in JSON_ENDPOINTS:
                return jsonify({"error": "unauthorised"}), 401
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapped_view


def load_auth_config():
    data = read_json(AUTH_PATH, default=None)
    return data if isinstance(data, dict) else None


class LoginThrottle:
    """In-memory record of recent failed logins per client address."""

    def __init__(self, max_failures: int, window: timedelta):
        self.max_failures = max_failures
        self.window = window.total_seconds()
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        attempts = [t for t in self._failures.get(key, []) if now - t < self.window]
        if attempts:
            self._failures[key] = attempts
        else:
            self._failures.pop(key, None)
        return attempts

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key, time.monotonic())) >= self.max_failures

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = time.monotonic()
            self._recent(key, now)
            self._failures.setdefault(key, []).append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


login_throttle = LoginThrottle(MAX_LOGIN_FAILURES, LOGIN_WINDOW)


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("dashboard"))

    error = None

    if request.method == "POST":
        client = request.remote_addr or "unknown"

        if login_throttle.is_blocked(client):
            minutes = int(LOGIN_WINDOW.total_seconds() // 60)
            return render_template(
                "login.html",
                error=f"Too many failed attempts. Try again in {minutes} minutes.",
            ), 429

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        auth_config = load_auth_config()

        if not auth_config:
            error = "Authentication configuration is missing."
        else:
            stored_username = str(auth_config.get("username", ""))
            stored_hash = str(auth_config.get("password_hash", ""))

            username_ok = hmac.compare_digest(username, stored_username)
            password_ok = bool(stored_hash) and check_password_hash(stored_hash, password)

            if username_ok and password_ok:
                login_throttle.reset(client)
                csrf = session.get("csrf_token")
                session.clear()
                session["csrf_token"] = csrf or secrets.token_urlsafe(32)
                session["logged_in"] = True
                session["username"] = username
                session["last_activity"] = datetime.now(timezone.utc).isoformat()
                return redirect(url_for("dashboard"))

            login_throttle.record_failure(client)
            error = "Invalid username or password."

    return render_template("login.html", error=error)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Dashboard helpers
# ---------------------------------------------------------------------------

def get_today_cutoff() -> datetime:
    """Today's local midnight."""
    return datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)


def get_top_domains_reset_time():
    data = read_json(TOP_DOMAINS_RESET_PATH, default={})
    if not isinstance(data, dict) or not data.get("reset_at"):
        return None
    try:
        return datetime.fromisoformat(data["reset_at"])
    except (TypeError, ValueError):
        return None


def get_top_domains_cutoff() -> datetime:
    """Use today's midnight unless the DNS overview was reset later."""
    today = get_today_cutoff()
    reset_time = get_top_domains_reset_time()
    return reset_time if reset_time and reset_time > today else today


_noise_patterns: list[str] = []


def load_noise_patterns() -> list[str]:
    data = read_json(NOISE_PATTERNS_PATH, default=[])
    if not isinstance(data, list):
        return []
    return [str(p).lower().strip() for p in data if str(p).strip()]


def reload_noise_patterns() -> int:
    global _noise_patterns
    _noise_patterns = load_noise_patterns()
    return len(_noise_patterns)


reload_noise_patterns()


def is_noise_domain(domain: str | None) -> bool:
    """True if a domain matches a noise pattern (the pattern or one of its subdomains)."""
    if not domain:
        return False
    domain = domain.lower().strip().rstrip(".")
    return any(domain == p or domain.endswith("." + p) for p in _noise_patterns)


def load_device_aliases() -> dict:
    """
    Friendly device names from data/device_aliases.json, e.g.
    {"192.168.1.20": "Living room TV"}. Manual because SafeConnect-Pi is not
    the DHCP server, so automatic hostname discovery is unreliable.
    """
    data = read_json(DEVICE_ALIASES_PATH, default={})
    return data if isinstance(data, dict) else {}


_hostname_cache: dict[str, tuple[str, float]] = {}
_hostname_lock = threading.Lock()
HOSTNAME_CACHE_SECONDS = 600


def resolve_hostname(ip: str) -> str:
    """Best-effort reverse lookup, cached so the dashboard does not stall on every poll."""
    now = time.monotonic()
    with _hostname_lock:
        cached = _hostname_cache.get(ip)
        if cached and now - cached[1] < HOSTNAME_CACHE_SECONDS:
            return cached[0]

    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        hostname = "--"

    with _hostname_lock:
        _hostname_cache[ip] = (hostname, now)
    return hostname


def get_device_name(ip: str, aliases: dict | None = None) -> str:
    aliases = aliases if aliases is not None else load_device_aliases()
    return aliases.get(ip) or resolve_hostname(ip)


def rows_since(cutoff: datetime, where: str = "", params: tuple = (), limit: int | None = None):
    """Events newer than cutoff, newest first."""
    sql = (
        "SELECT id, timestamp, client_ip, domain, action, response_ip, block_category, block_reason "
        "FROM dns_events WHERE timestamp >= ?"
    )
    if where:
        sql += f" AND {where}"
    sql += " ORDER BY id DESC"
    if limit:
        sql += f" LIMIT {int(limit)}"
    return get_db().execute(sql, (to_iso(cutoff), *params)).fetchall()


def get_active_devices(window_minutes: int = DEVICE_ACTIVE_WINDOW_MINUTES) -> list[dict]:
    conn = get_db()
    networks = get_lan_networks()
    active_cutoff = to_iso(datetime.now() - timedelta(minutes=window_minutes))
    today_cutoff = to_iso(get_today_cutoff())

    active = conn.execute(
        """
        SELECT client_ip, COUNT(*) AS total_queries
        FROM dns_events
        WHERE timestamp >= ?
        GROUP BY client_ip
        ORDER BY total_queries DESC
        """,
        (active_cutoff,),
    ).fetchall()

    blocked_rows = conn.execute(
        "SELECT client_ip, domain FROM dns_events WHERE action = 'blocked' AND timestamp >= ?",
        (today_cutoff,),
    ).fetchall()

    blocked_today: dict[str, int] = {}
    for row in blocked_rows:
        if not is_noise_domain(row["domain"]):
            blocked_today[row["client_ip"]] = blocked_today.get(row["client_ip"], 0) + 1

    aliases = load_device_aliases()
    devices = []
    for row in active:
        ip = row["client_ip"]
        if not is_lan_client(ip, networks):
            continue
        devices.append({
            "client_ip": ip,
            "hostname": get_device_name(ip, aliases),
            "blocked_queries": blocked_today.get(ip, 0),
        })

    return devices


def get_system_notices() -> dict:
    latest = get_db().execute(
        "SELECT timestamp FROM dns_events ORDER BY id DESC LIMIT 1"
    ).fetchone()

    enabled_count = sum(1 for item in load_blocklist_sources() if item.get("enabled"))
    blocked_domains = int((read_deployment_status() or {}).get("domain_count", 0) or 0)
    mode = load_system_mode()

    last_update = "--"
    if latest and latest["timestamp"]:
        try:
            last_update = datetime.fromisoformat(latest["timestamp"]).strftime("%H:%M:%S • %d %b %Y")
        except ValueError:
            last_update = latest["timestamp"]

    return {
        "system_status": "Monitoring active" if mode == "monitoring" else "Filtering active",
        "last_update": last_update,
        "protection_lists": f"{enabled_count} enabled | {blocked_domains:,} domains blocked",
    }


MULTIPART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "com.br", "com.tr", "com.es",
}

SERVICE_RULES = {
    "youtube.com": ["youtube.com", "ytimg.com", "youtubei.googleapis.com", "youtube.googleapis.com", "googlevideo.com"],
    "google.com": ["google.com", "google.es", "gstatic.com", "googleusercontent.com"],
    "microsoft/office": ["office.com", "officeapps.live.com", "office.net", "microsoftonline.com", "spo-msedge.net"],
    "tiktok": ["tiktok.com", "tiktokv.eu", "tiktokcdn-eu.com", "tiktokcdn.com"],
    "booking.com": ["booking.com", "bstatic.com"],
    "whatsapp.net": ["whatsapp.net"],
    "instagram.com": ["instagram.com"],
    "chatgpt.com": ["chatgpt.com", "openai.com"],
}


def get_base_domain(domain: str) -> str:
    """
    Reduce a hostname to a readable base domain for dashboard summaries,
    e.g. o195198.ingest.us.sentry.io -> sentry.io, www.bbc.co.uk -> bbc.co.uk.
    """
    if not domain:
        return domain

    domain = domain.lower().strip().rstrip(".")
    if domain.startswith("www."):
        domain = domain[4:]

    parts = domain.split(".")
    if len(parts) <= 2:
        return domain

    if ".".join(parts[-2:]) in MULTIPART_SUFFIXES:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:])


def normalize_domain_for_summary(domain: str) -> str:
    """Group related subdomains under one service label for summary views only."""
    if not domain:
        return domain

    domain = domain.lower().strip().rstrip(".")
    for label, suffixes in SERVICE_RULES.items():
        if any(domain == s or domain.endswith("." + s) for s in suffixes):
            return label

    return get_base_domain(domain)


def deduplicate_recent_rows(rows):
    """
    Remove duplicate display rows. If the same time, client and domain appear
    as both allowed and blocked (A and AAAA lookups), keep the blocked one.
    """
    deduped = {}
    for r in rows:
        key = (r["timestamp"], r["client_ip"], r["domain"])
        existing = deduped.get(key)
        if existing is None or (
            str(existing["action"]).lower() != "blocked" and str(r["action"]).lower() == "blocked"
        ):
            deduped[key] = r
    return list(deduped.values())


def serialise_events(rows) -> list[dict]:
    keys = ("id", "timestamp", "client_ip", "domain", "action", "response_ip", "block_category", "block_reason")
    return [{k: r[k] for k in keys} for r in rows]


def filtered_recent(where: str = "") -> list:
    networks = get_lan_networks()
    rows = []
    for r in rows_since(get_today_cutoff(), where=where, limit=5000):
        if not is_lan_client(r["client_ip"], networks) or is_noise_domain(r["domain"]):
            continue
        rows.append(r)
        if len(rows) >= RECENT_LIMIT:
            break
    return deduplicate_recent_rows(rows)


# ---------------------------------------------------------------------------
# Dashboard routes
# ---------------------------------------------------------------------------

@app.route("/")
@login_required
def home():
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/stats")
@login_required
def stats():
    """Today's totals for home-network devices (all figures cover the same period)."""
    networks = get_lan_networks()
    rows = get_db().execute(
        "SELECT client_ip, domain, action FROM dns_events WHERE timestamp >= ?",
        (to_iso(get_today_cutoff()),),
    ).fetchall()

    total = allowed = blocked = 0
    blocked_counts: dict[str, int] = {}

    for r in rows:
        if not is_lan_client(r["client_ip"], networks):
            continue
        total += 1
        action = r["action"]
        if action == "blocked":
            if is_noise_domain(r["domain"]):
                continue
            blocked += 1
            blocked_counts[r["domain"]] = blocked_counts.get(r["domain"], 0) + 1
        elif action in {"allowed", "would_block"}:
            allowed += 1

    top_blocked = sorted(blocked_counts.items(), key=lambda kv: kv[1], reverse=True)[:3]

    return jsonify({
        "total_events": total,
        "allowed": allowed,
        "blocked": blocked,
        "top_blocked_domains": [{"domain": d, "hits": h} for d, h in top_blocked],
    })


@app.route("/top-domains")
@login_required
def top_domains():
    networks = get_lan_networks()
    counts: dict[str, int] = {}

    for r in rows_since(get_top_domains_cutoff(), where="domain IS NOT NULL AND domain != ''"):
        if not is_lan_client(r["client_ip"], networks) or is_noise_domain(r["domain"]):
            continue
        label = normalize_domain_for_summary(r["domain"])
        counts[label] = counts.get(label, 0) + 1

    top = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:15]
    return jsonify([{"domain": d, "hits": h} for d, h in top])


@app.route("/recent")
@login_required
def recent():
    return jsonify(serialise_events(filtered_recent()))


@app.route("/recent-blocked")
@login_required
def recent_blocked():
    return jsonify(serialise_events(filtered_recent(where="action = 'blocked'")))


@app.route("/devices")
@login_required
def devices():
    return jsonify({"devices": get_active_devices()})


@app.route("/notices")
@login_required
def notices():
    return jsonify(get_system_notices())


@app.route("/system-mode", methods=["GET"])
@login_required
def get_system_mode():
    return jsonify({"mode": load_system_mode()})


@app.route("/system-mode", methods=["POST"])
@login_required
def update_system_mode():
    data = request.get_json(silent=True) or {}
    mode = str(data.get("mode", "")).strip().lower()

    if mode not in VALID_SYSTEM_MODES:
        return jsonify({"error": "Invalid mode"}), 400

    previous_mode = load_system_mode()
    if not save_system_mode(mode):
        return jsonify({"error": "Failed to save mode"}), 500

    result = deploy_current_mode_configuration()
    if not result.get("success"):
        save_system_mode(previous_mode)
        return jsonify({
            "error": "Mode change could not be applied; previous mode kept",
            "mode": previous_mode,
            "details": result.get("message", "Unknown error"),
        }), 500

    return jsonify({"mode": mode, "message": f"Mode changed to {mode} and applied successfully"})


@app.route("/admin/reset-dns-overview", methods=["POST"])
@login_required
def reset_dns_overview():
    try:
        write_json_atomic(TOP_DOMAINS_RESET_PATH, {"reset_at": datetime.now().isoformat(timespec="seconds")})
    except OSError:
        log.exception("Could not reset DNS overview")
        return jsonify({"success": False, "message": "Could not save the reset time."}), 500

    return jsonify({"success": True, "message": "DNS Activity Overview reset successfully."})


@app.route("/admin/reload-noise", methods=["POST"])
@login_required
def reload_noise():
    count = reload_noise_patterns()
    return jsonify({"message": f"Noise patterns reloaded. {count} patterns active."})


# ---------------------------------------------------------------------------
# Blocklist, whitelist and SafeSearch routes
# ---------------------------------------------------------------------------

@app.route("/blocklists")
@login_required
def blocklists_page():
    deployment_status = dict(read_deployment_status() or {})

    last_applied = deployment_status.get("last_applied")
    if last_applied:
        try:
            deployment_status["last_applied_formatted"] = datetime.fromisoformat(last_applied).strftime("%H:%M • %d %b %Y")
        except ValueError:
            deployment_status["last_applied_formatted"] = last_applied
    else:
        deployment_status["last_applied_formatted"] = "--"

    return render_template(
        "blocklists.html",
        blocklists=load_blocklist_sources(),
        whitelist=load_whitelist_entries(),
        deployment_status=deployment_status,
        safesearch_state=load_safesearch_state(),
    )


@app.route("/safesearch/toggle", methods=["POST"])
@login_required
def safesearch_toggle():
    enabled = request.form.get("enabled") == "true"

    previous_state = load_safesearch_state()
    new_state = copy.deepcopy(previous_state)
    new_state["enabled"] = enabled
    save_safesearch_state(new_state)

    result = deploy_current_mode_configuration()
    if not result.get("success"):
        save_safesearch_state(previous_state)
        flash(f"SafeSearch update failed. Previous setting kept: {result.get('message')}", "warning")
    elif enabled:
        flash("SafeSearch enabled successfully.", "success")
    else:
        flash("SafeSearch disabled successfully.", "error")

    return redirect(url_for("blocklists_page"))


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
            "error",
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

    if not result.get("success"):
        message = f"Configuration update failed. {result.get('error', 'Unknown error.')}"
        write_deployment_status(status="failed", domain_count=0, message=message)
        flash(message, "error")
        return redirect(url_for("blocklists_page"))

    deployment = deploy_current_mode_configuration()

    if not deployment.get("success"):
        message = f"Configuration generated, but deployment failed: {deployment.get('message')}"
        write_deployment_status(status="warning", domain_count=result.get("domain_count", 0), message=message)
        flash(message, "warning")
    else:
        clear_blocklist_pending_updates()
        write_deployment_status(
            status="success",
            domain_count=result.get("domain_count", 0),
            message="Configuration applied successfully.",
        )
        flash(
            f"Configuration applied successfully. "
            f"{result['domain_count']:,} domains blocked. "
            f"{result['loaded_count']} source(s) loaded. "
            f"{result['failed_count']} source(s) failed.",
            "success",
        )

    if result["failed_count"] > 0:
        flash(f"{result['failed_count']} source(s) failed during update.", "warning")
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
        flash("Whitelist domain added. Apply the configuration to make it live.", "success")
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


ensure_database()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    # Development server only. Use gunicorn for a real deployment (see README).
    app.run(host=os.environ.get("SAFECONNECT_HOST", "0.0.0.0"), port=int(os.environ.get("SAFECONNECT_PORT", "5000")))
