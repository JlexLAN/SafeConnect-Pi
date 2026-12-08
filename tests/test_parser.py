import sqlite3
from datetime import datetime

import pytest

from scripts import parse_dnsmasq_log as parser_module
from scripts.parse_dnsmasq_log import BlockIndex, LogParser

NOW = datetime(2026, 12, 8, 12, 0, 0)


def run(lines, mode="filtering", index=None, pending=None):
    p = LogParser(mode, index or BlockIndex({}), now=NOW, pending=pending)
    for i, line in enumerate(lines):
        p.feed(line, f"k{i}")
    return p


def events(p):
    return [(e[1], e[3], e[4], e[5]) for e in p.events]  # client, domain, action, response


def test_serial_numbers_match_answers_to_the_right_device():
    p = run([
        "Dec  8 10:00:01 dnsmasq[1]: 1 192.168.1.10/5000 query[A] news.com from 192.168.1.10",
        "Dec  8 10:00:01 dnsmasq[1]: 2 192.168.1.11/5001 query[A] news.com from 192.168.1.11",
        "Dec  8 10:00:01 dnsmasq[1]: 1 192.168.1.10/5000 forwarded news.com to 1.1.1.1",
        "Dec  8 10:00:01 dnsmasq[1]: 2 192.168.1.11/5001 cached news.com is 1.2.3.4",
        "Dec  8 10:00:02 dnsmasq[1]: 1 192.168.1.10/5000 reply news.com is 1.2.3.4",
        "Dec  8 10:00:02 dnsmasq[1]: 1 192.168.1.10/5000 reply news.com is 1.2.3.5",
        "Dec  8 10:00:03 dnsmasq[1]: 3 fd00::5/5002 query[AAAA] ads.example.com from fd00::5",
        "Dec  8 10:00:03 dnsmasq[1]: 3 fd00::5/5002 config ads.example.com is ::",
    ])
    assert events(p) == [
        ("192.168.1.11", "news.com", "allowed", "1.2.3.4"),
        ("192.168.1.10", "news.com", "allowed", "1.2.3.4"),
        ("fd00::5", "ads.example.com", "blocked", "::"),
    ]
    assert p.events[0][0] == "2026-12-08T10:00:01"


def test_cname_chain_counts_once():
    p = run([
        "Dec  8 10:00:01 dnsmasq[1]: 7 192.168.1.10/5000 query[A] www.site.com from 192.168.1.10",
        "Dec  8 10:00:01 dnsmasq[1]: 7 192.168.1.10/5000 reply www.site.com is <CNAME>",
        "Dec  8 10:00:01 dnsmasq[1]: 7 192.168.1.10/5000 reply site.cdn.net is 5.6.7.8",
    ])
    assert len(p.events) == 1


def test_logs_without_serials_still_work():
    p = run([
        "Dec  8 10:00:02 dnsmasq[1]: query[A] news.com from 192.168.0.11",
        "Dec  8 10:00:02 dnsmasq[1]: forwarded news.com to 1.1.1.1",
        "Dec  8 10:00:02 dnsmasq[1]: reply news.com is 1.2.3.4",
        "Dec  8 10:00:02 dnsmasq[1]: reply news.com is 1.2.3.5",
        "Dec  8 10:00:03 dnsmasq[1]: query[A] news.com from 192.168.0.12",
        "Dec  8 10:00:03 dnsmasq[1]: cached news.com is 1.2.3.4",
        "Dec  8 10:00:09 dnsmasq[1]: query[A] news.com from 192.168.0.13",
        "Dec  8 10:00:09 dnsmasq[1]: forwarded news.com to 1.1.1.1",
        "Dec  8 10:00:09 dnsmasq[1]: reply news.com is 1.2.3.4",
    ])
    assert [e[0] for e in events(p)] == ["192.168.0.11", "192.168.0.12", "192.168.0.13"]


def test_monitoring_marks_subdomains_of_blocked_domains():
    index = BlockIndex({"tracker.com": {"category": "general", "source": "List"}}, whitelist=["ok.tracker.com"])
    p = run([
        "Dec  8 10:00:01 dnsmasq[1]: 1 192.168.1.10/1 query[A] cdn.tracker.com from 192.168.1.10",
        "Dec  8 10:00:01 dnsmasq[1]: 1 192.168.1.10/1 reply cdn.tracker.com is 9.9.9.9",
        "Dec  8 10:00:01 dnsmasq[1]: 2 192.168.1.10/1 query[A] ok.tracker.com from 192.168.1.10",
        "Dec  8 10:00:01 dnsmasq[1]: 2 192.168.1.10/1 reply ok.tracker.com is 9.9.9.9",
    ], mode="monitoring", index=index)
    assert [e[2] for e in events(p)] == ["would_block", "allowed"]
    assert p.events[0][7] == "general"


def test_pending_queries_carry_over_between_runs():
    first = run(["Dec  8 11:59:59 dnsmasq[1]: 5 192.168.1.10/1 query[A] slow.com from 192.168.1.10"])
    assert first.events == []
    second = run(["Dec  8 12:00:00 dnsmasq[1]: 5 192.168.1.10/1 reply slow.com is 1.1.1.1"], pending=first.pending_state())
    assert events(second) == [("192.168.1.10", "slow.com", "allowed", "1.1.1.1")]


def test_old_pending_queries_are_dropped():
    p = run(["Dec  8 09:00:00 dnsmasq[1]: 5 192.168.1.10/1 query[A] slow.com from 192.168.1.10"])
    assert p.pending_state()["by_serial"] == {}


@pytest.fixture
def parser_env(data_dir, monkeypatch, tmp_path):
    monkeypatch.setattr(parser_module, "PARSER_STATE_PATH", tmp_path / "data" / "parser_state.json")
    monkeypatch.setattr(parser_module, "ACTIVE_BLOCKED_DOMAINS_PATH", tmp_path / "data" / "active.json")
    return tmp_path


def test_main_is_incremental_and_handles_rotation(parser_env):
    log = parser_env / "dnsmasq.log"
    db = parser_env / "data" / "dns_logs.db"
    log.write_text(
        "Dec  8 10:00:01 dnsmasq[1]: 1 192.168.1.10/1 query[A] a.com from 192.168.1.10\n"
        "Dec  8 10:00:01 dnsmasq[1]: 1 192.168.1.10/1 reply a.com is 1.1.1.1\n"
    )
    assert parser_module.main(log, db) == 0
    assert parser_module.main(log, db) == 0  # nothing new, no duplicates

    with log.open("a") as f:
        f.write("Dec  8 10:00:02 dnsmasq[1]: 2 192.168.1.10/1 query[A] b.com from 192.168.1.10\n")
        f.write("Dec  8 10:00:02 dnsmasq[1]: 2 192.168.1.10/1 config b.com is 0.0.0.0\n")
        f.write("Dec  8 10:00:03 dnsmasq[1]: 3 192.168.1.10/1 query[A] partial")  # no newline yet
    parser_module.main(log, db)

    log.write_text(  # rotated (copytruncate): smaller file
        "Dec  8 10:05:00 dnsmasq[1]: 9 192.168.1.10/1 query[A] c.com from 192.168.1.10\n"
        "Dec  8 10:05:00 dnsmasq[1]: 9 192.168.1.10/1 reply c.com is 1.1.1.1\n"
    )
    parser_module.main(log, db)

    rows = sqlite3.connect(db).execute("SELECT domain, action FROM dns_events ORDER BY id").fetchall()
    assert rows == [("a.com", "allowed"), ("b.com", "blocked"), ("c.com", "allowed")]


def test_parser_works_after_dashboard_created_database(parser_env):
    """Regression: the parser used to crash if the dashboard created the table first."""
    db = parser_env / "data" / "dns_logs.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE dns_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, client_ip TEXT, "
        "query_type TEXT, domain TEXT, action TEXT, response_ip TEXT, block_category TEXT, block_reason TEXT)"
    )
    conn.commit()
    conn.close()

    log = parser_env / "dnsmasq.log"
    log.write_text(
        "Dec  8 10:00:01 dnsmasq[1]: 1 192.168.1.10/1 query[A] a.com from 192.168.1.10\n"
        "Dec  8 10:00:01 dnsmasq[1]: 1 192.168.1.10/1 reply a.com is 1.1.1.1\n"
    )
    assert parser_module.main(log, db) == 0


def test_old_line_number_state_is_upgraded_without_reimporting(parser_env):
    log = parser_env / "dnsmasq.log"
    db = parser_env / "data" / "dns_logs.db"
    log.write_text(
        "Dec  8 10:00:01 dnsmasq[1]: query[A] a.com from 192.168.1.10\n"
        "Dec  8 10:00:01 dnsmasq[1]: reply a.com is 1.1.1.1\n"
        "Dec  8 10:00:02 dnsmasq[1]: query[A] b.com from 192.168.1.10\n"
        "Dec  8 10:00:02 dnsmasq[1]: reply b.com is 1.1.1.1\n"
    )
    parser_module.save_parser_state({"last_line": 2})
    parser_module.main(log, db)
    rows = sqlite3.connect(db).execute("SELECT domain FROM dns_events").fetchall()
    assert rows == [("b.com",)]
