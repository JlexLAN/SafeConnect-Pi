import sqlite3
from datetime import datetime

from app import common


def dashboard_style_table(conn):
    """The table the dashboard used to create before the schemas were unified."""
    conn.execute(
        """CREATE TABLE dns_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, client_ip TEXT,
            query_type TEXT, domain TEXT, action TEXT, response_ip TEXT,
            block_category TEXT, block_reason TEXT)"""
    )


def test_init_db_upgrades_old_dashboard_table(tmp_path):
    conn = sqlite3.connect(tmp_path / "db.sqlite")
    dashboard_style_table(conn)
    conn.execute("INSERT INTO dns_events (timestamp, client_ip, domain, action) VALUES ('Mar  3 10:00:00', '192.168.0.5', 'a.com', 'allowed')")

    common.init_db(conn)

    columns = {row[1] for row in conn.execute("PRAGMA table_info(dns_events)")}
    assert {"event_key", "block_source"} <= columns
    ts = conn.execute("SELECT timestamp FROM dns_events").fetchone()[0]
    assert ts.endswith("-03-03T10:00:00")


def test_init_db_is_idempotent(tmp_path):
    conn = sqlite3.connect(tmp_path / "db.sqlite")
    common.init_db(conn)
    common.init_db(conn)


def test_lan_client_defaults_cover_common_home_networks():
    for ip in ["192.168.0.10", "192.168.1.20", "10.0.0.7", "172.16.4.2", "fd00::5"]:
        assert common.is_lan_client(ip), ip
    for ip in ["127.0.0.1", "::1", "8.8.8.8", "", None, "not-an-ip"]:
        assert not common.is_lan_client(ip), ip


def test_lan_subnets_from_environment(monkeypatch):
    monkeypatch.setenv("SAFECONNECT_LAN_SUBNETS", "192.168.1.0/24")
    assert common.is_lan_client("192.168.1.9")
    assert not common.is_lan_client("192.168.0.9")


def test_lan_subnets_from_settings(data_dir):
    common.write_json_atomic(common.SETTINGS_PATH, {"lan_subnets": ["10.1.0.0/16"]})
    assert common.is_lan_client("10.1.2.3")
    assert not common.is_lan_client("192.168.1.1")


def test_syslog_timestamp_handles_new_year():
    new_year = datetime(2027, 1, 1, 0, 5)
    assert common.syslog_to_datetime("Dec 31 23:59:00", now=new_year) == datetime(2026, 12, 31, 23, 59)
    assert common.syslog_to_datetime("Jan  1 00:01:00", now=new_year) == datetime(2027, 1, 1, 0, 1)
    assert common.syslog_to_datetime("garbage") is None


def test_write_json_atomic_leaves_no_temp_files(tmp_path):
    target = tmp_path / "x.json"
    common.write_json_atomic(target, {"a": 1})
    assert common.read_json(target) == {"a": 1}
    assert [p.name for p in tmp_path.iterdir()] == ["x.json"]


def test_system_mode_round_trip(data_dir):
    assert common.load_system_mode() == "filtering"
    assert common.save_system_mode("monitoring")
    assert common.load_system_mode() == "monitoring"
    assert not common.save_system_mode("bogus")
