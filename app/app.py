from flask import Flask, jsonify, render_template
import sqlite3

DB_PATH = "/var/lib/safeconnect/dns_logs.db"

app = Flask(__name__)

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
        SELECT id, timestamp, client_ip, domain, action, response_ip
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
        }
        for r in rows
    ]
    return jsonify(data)

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
