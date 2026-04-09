from flask import Flask, jsonify, render_template, g
from flask import request, redirect, url_for, flash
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
    deploy_blocklist_to_dnsmasq,
    write_deployment_status,
    read_deployment_status   
)
import sqlite3
import os
from datetime import datetime, timedelta
import socket

DB_PATH = os.environ.get("SAFECONNECT_DB", "data/dns_logs.db")

app = Flask(
    __name__,
    template_folder="../templates",
    static_folder="../static"
)
app.secret_key = "safeconnect-dev-key"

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



def ensure_dev_data():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Create table if not exists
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

    # Check if table empty
    count = cur.execute("SELECT COUNT(*) FROM dns_events").fetchone()[0]

    if count == 0:
        print("[DEV] Seeding test data...")
        cur.executemany("""
        INSERT INTO dns_events (timestamp, client_ip, query_type, domain, action, response_ip, block_category, block_reason)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, [
            ("2026-02-20 12:00:00", "192.168.0.10", "A", "google.com", "allowed", "142.251.142.142", None, None),
            ("2026-02-20 12:00:10", "192.168.0.11", "A", "youtube.com", "allowed", "142.250.200.14", None, None),
            # Blocked examples now include category + reason:
            ("2026-02-20 12:00:15", "192.168.0.15", "A", "adult-test.example", "blocked", "0.0.0.0", "adult", "Matched keyword 'adult' (dev seed)"),
            ("2026-02-20 12:00:20", "192.168.0.21", "A", "phish-test.example", "blocked", "0.0.0.0", "malware", "Matched keyword 'phish' (dev seed)"),

            ("2026-02-20 12:00:25", "192.168.0.10", "A", "google.com", "allowed", "142.251.142.142", None, None),
        ])

    conn.commit()
    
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



def get_active_devices(window_minutes: int = 15):
    """
    Build a recent device list from DNS events.
    A device is considered active if seen within the last window_minutes.
    """
    conn = get_db()
    rows = conn.execute(
        """
        SELECT
            client_ip,
            MAX(timestamp) AS last_seen,
            COUNT(*) AS total_queries,
            SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked_queries
        FROM dns_events
        WHERE client_ip IS NOT NULL AND client_ip != ''
        GROUP BY client_ip
        ORDER BY total_queries DESC
        """
    ).fetchall()

    now = datetime.now()
    cutoff = now - timedelta(minutes=window_minutes)

    devices = []
    for row in rows:
        last_seen_raw = row["last_seen"]
        last_seen_dt = parse_syslog_timestamp(last_seen_raw)

        if last_seen_dt is None:
            continue

        if last_seen_dt >= cutoff and row["client_ip"] != "127.0.0.1":
            devices.append({
                "client_ip": row["client_ip"],
                "hostname": get_device_name(row["client_ip"]),
                "status": "Active",
                "last_seen": last_seen_raw,
                "total_queries": row["total_queries"],
                "blocked_queries": row["blocked_queries"] or 0
            })

    return devices

DEVICE_ALIASES = {
    "192.168.220.134": "john-Ubuntu-HelpDesk",
}
def get_device_name(ip: str) -> str:
    """
    Return a friendly device name if one is known.
    Falls back to reverse DNS, then '--'.
    """
    if ip in DEVICE_ALIASES:
        return DEVICE_ALIASES[ip]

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
    """
    Return simple operational notice data for the dashboard.
    """
    conn = get_db()
    row = conn.execute(
        """
        SELECT MAX(timestamp) AS last_ingestion
        FROM dns_events
        """
    ).fetchone()

    last_ingestion = row["last_ingestion"] if row and row["last_ingestion"] else None

     # Determine system status based on recency
    status = "No recent activity detected"

    if last_ingestion:
        try:
            last_dt = datetime.strptime(last_ingestion, "%b %d %H:%M:%S")
            now = datetime.now().replace(year=last_dt.year)

            if now - last_dt < timedelta(minutes=5):
                status = "Monitoring network activity"
            else:
                status = "No recent activity detected"
        except Exception:
            status = "Monitoring network activity"

    return {
        "system_status": status,
        "last_update": last_ingestion or "--",
        "protection_lists": "Active (basic)"  # placeholder
    }


@app.route("/")
def home():
    return "SafeConnect-Pi Dashboard Backend Running\n"

@app.route("/stats")
def stats():
    conn = get_db()

    total = conn.execute(
        "SELECT COUNT(*) AS count FROM dns_events"
    ).fetchone()["count"]

    blocked = conn.execute(
        "SELECT COUNT(*) AS count FROM dns_events WHERE action='blocked'"
    ).fetchone()["count"]

    allowed = conn.execute(
        "SELECT COUNT(*) AS count FROM dns_events WHERE action='allowed'"
    ).fetchone()["count"]

    # 🔹 NEW: Most blocked domain (all-time)
    most_blocked_row = conn.execute("""
        SELECT domain, COUNT(*) AS hits
        FROM dns_events
        WHERE action='blocked'
        GROUP BY domain
        ORDER BY hits DESC
        LIMIT 1
    """).fetchone()

    most_blocked = most_blocked_row["domain"] if most_blocked_row else None

    return jsonify({
        "total_events": total,
        "allowed": allowed,
        "blocked": blocked
    })

@app.route("/top-domains")
def top_domains():
    conn = get_db()
    rows = conn.execute(
        """
        SELECT domain, COUNT(*) AS hits
        FROM dns_events
        GROUP BY domain
        ORDER BY hits DESC
        LIMIT 10;
        """
    ).fetchall()
    

    data = [{"domain": r["domain"], "hits": r["hits"]} for r in rows]
    return jsonify(data)

@app.route("/recent")
def recent():
    conn = get_db()
    rows = conn.execute(
        """
        SELECT id, timestamp, client_ip, domain, action, response_ip, block_category, block_reason
        FROM dns_events
        ORDER BY id DESC
        LIMIT 20;
        """
    ).fetchall()
    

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
        for r in rows
    ]
    return jsonify(data)

@app.route("/devices")
def devices():
    return jsonify({
        "devices": get_active_devices(window_minutes=15)
    })

@app.route("/notices")
def notices():
    return jsonify(get_system_notices())

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")

@app.route("/blocklists")
def blocklists_page():
    blocklists = load_blocklist_sources()
    whitelist = load_whitelist_entries()
    deployment_status = read_deployment_status
    return render_template("blocklists.html", blocklists=blocklists, whitelist=whitelist, deployment_status=deployment_status)

@app.route("/blocklist/toggle", methods=["POST"])
def blocklist_toggle():
    source = request.form.get("source", "").strip()

    if source:
        toggle_blocklist_entry(source)

    return redirect(url_for("blocklists_page"))

@app.route("/blocklist/add", methods=["POST"])
def blocklist_add():
    source = request.form.get("source", "").strip()

    if source:
        add_blocklist_entry(source)

    return redirect(url_for("blocklists_page"))

@app.route("/blocklist/remove", methods=["POST"])
def blocklist_remove():
    source = request.form.get("source", "").strip()

    if source:
        remove_blocklist_entry(source)

    return redirect(url_for("blocklists_page"))

@app.route("/blocklists/apply", methods=["POST"])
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

    # Generation succeeded → now deploy to dnsmasq
    deployment_result = deploy_blocklist_to_dnsmasq()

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
def whitelist_toggle():
    entry_id = request.form.get("entry_id", "").strip()

    if entry_id:
        toggle_whitelist_entry(entry_id)

    return redirect(url_for("blocklists_page"))

@app.route("/whitelist/add", methods=["POST"])
def whitelist_add():
    domain = request.form.get("domain", "").strip()

    if domain:
        add_whitelist_entry(domain)

    return redirect(url_for("blocklists_page"))

@app.route("/whitelist/remove", methods=["POST"])
def whitelist_remove():
    entry_id = request.form.get("entry_id", "").strip()

    if entry_id:
        remove_whitelist_entry(entry_id)

    return redirect(url_for("blocklists_page"))

print(app.url_map)

if __name__ == "__main__":
    ensure_dev_data()
    app.run(host="0.0.0.0", port=5000)
