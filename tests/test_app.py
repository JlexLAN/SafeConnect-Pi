import re
from datetime import datetime

import pytest
from werkzeug.security import generate_password_hash

from app import app as app_module
from app import common


@pytest.fixture
def client(data_dir, monkeypatch):
    data = data_dir / "data"
    monkeypatch.setattr(app_module, "DB_PATH", data / "dns_logs.db")
    monkeypatch.setattr(app_module, "AUTH_PATH", data / "auth.json")
    monkeypatch.setattr(app_module, "TOP_DOMAINS_RESET_PATH", data / "top_domains_reset.json")
    monkeypatch.setattr(app_module, "DEVICE_ALIASES_PATH", data / "device_aliases.json")
    monkeypatch.setattr(app_module, "login_throttle", app_module.LoginThrottle(5, app_module.LOGIN_WINDOW))
    monkeypatch.setattr(app_module, "resolve_hostname", lambda ip: "--")

    common.write_json_atomic(data / "auth.json", {"username": "admin", "password_hash": generate_password_hash("pw")})
    app_module.ensure_database()
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


def csrf_from(client, path):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, password="pw"):
    token = csrf_from(client, "/login")
    return client.post("/login", data={"username": "admin", "password": password, "csrf_token": token})


def test_secret_key_is_not_a_public_default():
    assert app_module.app.secret_key != "safeconnect-dev-key"


def test_secret_key_file_created_when_env_missing(tmp_path, monkeypatch):
    monkeypatch.delenv("SAFECONNECT_SECRET_KEY")
    monkeypatch.setattr(app_module, "SECRET_KEY_PATH", tmp_path / "secret_key")
    key = app_module.load_secret_key()
    assert len(key) == 64
    assert app_module.load_secret_key() == key
    assert (tmp_path / "secret_key").stat().st_mode & 0o777 == 0o600


def test_login_and_pages(client):
    assert client.get("/dashboard").status_code == 302
    assert client.get("/stats").status_code == 401  # JSON endpoints say 401, not redirect
    assert login(client).status_code == 302
    for path in ["/dashboard", "/blocklists", "/stats", "/recent", "/recent-blocked", "/top-domains", "/devices", "/notices", "/system-mode"]:
        assert client.get(path).status_code == 200, path


def test_login_without_csrf_token_is_rejected(client):
    r = client.post("/login", data={"username": "admin", "password": "pw"})
    assert r.status_code == 400


def test_post_without_csrf_token_is_rejected(client):
    login(client)
    assert client.post("/whitelist/add", data={"domain": "ok.com"}).status_code == 400
    assert client.post("/system-mode", json={"mode": "monitoring"}).status_code == 400


def test_post_with_csrf_token_works(client):
    login(client)
    token = csrf_from(client, "/blocklists")
    r = client.post("/whitelist/add", data={"domain": "ok.com", "csrf_token": token})
    assert r.status_code == 302
    r = client.post("/admin/reset-dns-overview", headers={"X-CSRF-Token": token})
    assert r.status_code == 200


def test_login_throttle(client):
    for _ in range(5):
        assert login(client, password="wrong").status_code == 200
    assert login(client, password="pw").status_code == 429


def test_failed_mode_change_keeps_previous_mode(client, monkeypatch):
    login(client)
    token = csrf_from(client, "/blocklists")
    monkeypatch.setattr(app_module, "deploy_current_mode_configuration", lambda: {"success": False, "message": "nope"})
    r = client.post("/system-mode", json={"mode": "monitoring"}, headers={"X-CSRF-Token": token})
    assert r.status_code == 500
    assert common.load_system_mode() == "filtering"


def insert_events(rows):
    conn = common.connect_db(app_module.DB_PATH)
    conn.executemany(
        "INSERT INTO dns_events (timestamp, client_ip, query_type, domain, action, response_ip) VALUES (?, ?, 'A', ?, ?, ?)",
        rows,
    )
    conn.commit()
    conn.close()


def test_stats_work_on_any_private_subnet_and_use_one_time_window(client):
    now = common.to_iso(datetime.now())
    insert_events([
        (now, "192.168.1.20", "news.com", "allowed", "1.2.3.4"),
        (now, "10.0.0.5", "ads.com", "blocked", "0.0.0.0"),
        (now, "127.0.0.1", "local.com", "allowed", "1.2.3.4"),
        ("2020-01-01T10:00:00", "192.168.1.20", "old.com", "allowed", "1.2.3.4"),
    ])
    login(client)

    stats = client.get("/stats").get_json()
    assert stats["total_events"] == 2
    assert stats["allowed"] == 1
    assert stats["blocked"] == 1
    assert stats["top_blocked_domains"] == [{"domain": "ads.com", "hits": 1}]

    devices = {d["client_ip"]: d for d in client.get("/devices").get_json()["devices"]}
    assert set(devices) == {"192.168.1.20", "10.0.0.5"}
    assert devices["10.0.0.5"]["blocked_queries"] == 1

    recent = client.get("/recent").get_json()
    assert {r["domain"] for r in recent} == {"news.com", "ads.com"}


def test_noise_patterns_match_domain_and_subdomains(monkeypatch):
    monkeypatch.setattr(app_module, "_noise_patterns", ["fastly.net"])
    assert app_module.is_noise_domain("fastly.net")
    assert app_module.is_noise_domain("a.b.fastly.net")
    assert not app_module.is_noise_domain("notfastly.net")


@pytest.mark.parametrize("domain,expected", [
    ("o195198.ingest.us.sentry.io", "sentry.io"),
    ("www.bbc.co.uk", "bbc.co.uk"),
    ("r3.googlevideo.com", "youtube.com"),
])
def test_summary_grouping(domain, expected):
    assert app_module.normalize_domain_for_summary(domain) == expected
