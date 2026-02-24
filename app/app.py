from flask import Flask, jsonify, render_template
import sqlite3
import os


DB_PATH = os.environ.get("SAFECONNECT_DB", "data/dns_logs.db")

app = Flask(
    __name__,
    template_folder="../templates",
    static_folder="../static"
)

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
    conn.close()

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

@app.route("/")
def home():
    return "SafeConnect-Pi Dashboard Backend Running\n"

@app.route("/stats")
def stats():
    conn = get_db_connection()

    total = conn.execute(
        "SELECT COUNT(*) AS count FROM dns_events"
    ).fetchone()["count"]

    blocked = conn.execute(
        "SELECT COUNT(*) AS count FROM dns_events WHERE action='blocked'"
    ).fetchone()["count"]

    allowed = conn.execute(
        "SELECT COUNT(*) AS count FROM dns_events WHERE action='allowed'"
    ).fetchone()["count"]

    conn.close()

    return jsonify({
        "total_events": total,
        "allowed": allowed,
        "blocked": blocked
    })

@app.route("/top-domains")
def top_domains():
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT domain, COUNT(*) AS hits
        FROM dns_events
        GROUP BY domain
        ORDER BY hits DESC
        LIMIT 10;
        """
    ).fetchall()
    conn.close()

    data = [{"domain": r["domain"], "hits": r["hits"]} for r in rows]
    return jsonify(data)

@app.route("/recent")
def recent():
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT id, timestamp, client_ip, domain, action, response_ip, block_category, block_reason
        FROM dns_events
        ORDER BY id DESC
        LIMIT 20;
        """
    ).fetchall()
    conn.close()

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

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")



if __name__ == "__main__":
    ensure_dev_data()
    app.run(host="0.0.0.0", port=5000)
