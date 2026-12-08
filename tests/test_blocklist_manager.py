import shutil
from types import SimpleNamespace

import pytest

from app import blocklist_manager as bm

HAS_DNSMASQ = shutil.which("dnsmasq") is not None or bm.Path(bm.DNSMASQ_BIN).exists()


def test_extract_domains_rejects_unsafe_entries():
    text = "\n".join([
        "127.0.0.1 localhost",
        "0.0.0.0 0.0.0.0",
        "0.0.0.0 bad.com # trailing comment",
        "address=/x.com/0.0.0.0",
        "server=/y.com/",
        "local=/lan/",
        "||adblock.example^",
        "Ok.Com",
        "under_score.example.com",
        "-bad-.com",
        "! adblock comment",
        "a.b c.d e.f",
    ])
    assert bm.extract_domains_from_text(text) == {
        "bad.com", "x.com", "y.com", "adblock.example", "ok.com", "under_score.example.com",
    }


@pytest.mark.parametrize("domain,valid", [
    ("example.com", True),
    ("xn--80ak6aa92e.com", True),
    ("example.xn--p1ai", True),
    ("a_b.example.com", True),
    ("localhost", False),
    ("lan", False),
    ("0.0.0.0", False),
    ("-x.com", False),
    ("x-.com", False),
])
def test_is_valid_domain(domain, valid):
    assert bm.is_valid_domain(domain) is valid


@pytest.mark.parametrize("url,category", [
    ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/pro.txt", "general"),
    ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/fake.txt", "scam"),
    ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/anti.piracy.txt", "piracy"),
    ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/gambling.txt", "gambling"),
    ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/tif.txt", "threat"),
    ("https://example.org/lists/notifications.txt", "general"),
])
def test_classify_source(url, category):
    assert bm.classify_source(url)[0] == category


def test_explicit_category_wins():
    assert bm.classify_source({"source": "https://x/list.txt", "category": "adult"})[0] == "adult"


def test_whitelist_removes_subdomains_and_overrides_parent(data_dir, monkeypatch):
    bm.save_blocklist_sources([{"source": "https://lists/pro.txt", "enabled": True}])
    assert bm.add_whitelist_entry("https://Allowed.example.com/path")
    monkeypatch.setattr(bm, "download_blocklist", lambda url: "example.com\nallowed.example.com\ncdn.allowed.example.com\nother.org\n")

    result = bm.apply_blocklist_configuration()

    assert result["success"], result
    assert result["domain_count"] == 2  # example.com, other.org
    config = bm.FILTERING_CONFIG_PATH.read_text()
    assert "address=/example.com/0.0.0.0" in config
    assert "address=/allowed.example.com/" not in config
    assert "server=/allowed.example.com/#" in config


def test_apply_fails_when_every_download_fails(data_dir, monkeypatch):
    bm.save_blocklist_sources([{"source": "https://lists/pro.txt", "enabled": True}])
    monkeypatch.setattr(bm, "download_blocklist", lambda url: None)
    result = bm.apply_blocklist_configuration()
    assert not result["success"]
    assert not bm.FILTERING_CONFIG_PATH.exists()


def test_safesearch_uses_exact_names_and_ipv6(data_dir):
    config = bm.generate_safesearch_dnsmasq_config({"enabled": True, "google": {"enabled": True}, "youtube": {"enabled": True, "level": "strict"}})
    assert "host-record=www.google.com,google.com," in config
    assert "216.239.38.120,2001:4860:4802:32::78" in config
    assert "address=/google.com/" not in config  # would capture every Google subdomain
    assert "restrict.youtube.com" in config


def test_safesearch_disabled():
    assert "host-record" not in bm.generate_safesearch_dnsmasq_config({"enabled": False})


@pytest.mark.skipif(not HAS_DNSMASQ, reason="dnsmasq not installed")
def test_generated_configs_pass_dnsmasq_syntax_check(data_dir, tmp_path):
    blocklist = tmp_path / "b.conf"
    blocklist.write_text(bm.generate_dnsmasq_config({"ads.example.com", "x_y.example.org"}, {"ok.example.com"}))
    safesearch = tmp_path / "s.conf"
    safesearch.write_text(bm.generate_safesearch_dnsmasq_config({"enabled": True}))
    assert bm.check_config_syntax(blocklist)["success"]
    assert bm.check_config_syntax(safesearch)["success"]


@pytest.mark.skipif(not HAS_DNSMASQ, reason="dnsmasq not installed")
def test_syntax_check_rejects_bad_config(tmp_path):
    bad = tmp_path / "bad.conf"
    bad.write_text("not-a-real-option=1\n")
    assert not bm.check_config_syntax(bad)["success"]


class FakeSudo:
    """Records privileged commands; copies files for 'cp' and fails 'dnsmasq --test' on demand."""

    def __init__(self, fail_test=False):
        self.calls = []
        self.fail_test = fail_test

    def __call__(self, args, timeout=120):
        self.calls.append(args)
        if args[0] == "cp":
            bm.Path(args[2]).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(args[1], args[2])
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if args[:2] == ["dnsmasq", "--test"] and self.fail_test:
            return SimpleNamespace(returncode=1, stdout="", stderr="bad option")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


def test_deploy_restarts_only_after_full_test(data_dir, monkeypatch):
    bm.write_filtering_blocklist({"ads.example.com"})
    sudo = FakeSudo()
    monkeypatch.setattr(bm, "_run_privileged", sudo)
    monkeypatch.setattr(bm, "check_config_syntax", lambda p: {"success": True})

    result = bm.deploy_current_mode_configuration()

    assert result["success"], result
    assert sudo.calls[-2] == ["dnsmasq", "--test"]
    assert sudo.calls[-1] == ["systemctl", "restart", "dnsmasq"]
    assert "ads.example.com" in bm.LAST_GOOD_BLOCKLIST_PATH.read_text()


def test_failed_live_test_restores_last_good_and_does_not_restart(data_dir, monkeypatch):
    monkeypatch.setattr(bm, "check_config_syntax", lambda p: {"success": True})

    # First deployment succeeds and becomes the last good config.
    bm.write_filtering_blocklist({"good.example.com"})
    monkeypatch.setattr(bm, "_run_privileged", FakeSudo())
    assert bm.deploy_current_mode_configuration()["success"]

    # Second deployment fails the full dnsmasq test.
    bm.write_filtering_blocklist({"new.example.com"})
    sudo = FakeSudo(fail_test=True)
    monkeypatch.setattr(bm, "_run_privileged", sudo)
    result = bm.deploy_current_mode_configuration()

    assert not result["success"]
    assert "restored" in result["message"]
    assert ["systemctl", "restart", "dnsmasq"] not in sudo.calls
    live = bm.LIVE_DNSMASQ_BLOCKLIST_PATH.read_text()
    assert "good.example.com" in live and "new.example.com" not in live


def test_syntax_failure_stops_before_anything_goes_live(data_dir, monkeypatch):
    bm.write_filtering_blocklist({"x.example.com"})
    sudo = FakeSudo()
    monkeypatch.setattr(bm, "_run_privileged", sudo)
    monkeypatch.setattr(bm, "check_config_syntax", lambda p: {"success": False, "message": "bad"})

    assert not bm.deploy_current_mode_configuration()["success"]
    assert sudo.calls == []


def test_monitoring_mode_deploys_empty_blocklist(data_dir, monkeypatch):
    from app import common
    common.save_system_mode("monitoring")
    monkeypatch.setattr(bm, "_run_privileged", FakeSudo())
    monkeypatch.setattr(bm, "check_config_syntax", lambda p: {"success": True})

    assert bm.deploy_current_mode_configuration()["success"]
    assert "address=" not in bm.LIVE_DNSMASQ_BLOCKLIST_PATH.read_text()
