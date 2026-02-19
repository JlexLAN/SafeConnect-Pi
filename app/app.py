from flask import Flask, jsonify
import sqlite3

DB_PATH = "/var/lib/safeconnect/dns_logs.db"

app = Flask(__name__)

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

@app.route("/")
def home():
    return "SafeConnect-Pi Dashboard Backend Running"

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

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
