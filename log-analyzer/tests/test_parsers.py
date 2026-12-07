from datetime import datetime, timezone

import pytest

from log_analyzer.parsers import detect_format, parse_access_log, parse_auth_log


def test_parses_failed_and_accepted_ssh_lines():
    lines = [
        "Nov 14 10:13:00 web01 sshd[123]: Failed password for root from 203.0.113.45 port 48063 ssh2",
        "Nov 14 10:13:05 web01 sshd[124]: Failed password for invalid user admin from 198.51.100.1 port 1 ssh2",
        "Nov  4 09:00:00 web01 sshd[125]: Accepted publickey for alice from 10.0.0.5 port 5000 ssh2",
        "Nov 14 10:14:00 web01 sshd[126]: Invalid user oracle from 198.51.100.1 port 22",
        "Nov 14 10:15:00 web01 sshd[127]: Connection closed by 10.0.0.5 port 5000 [preauth]",
        "Nov 14 10:15:00 web01 CRON[99]: pam_unix(cron:session): session opened for user root",
    ]
    events = list(parse_auth_log(lines, year=2026))
    assert len(events) == 4

    root, admin, alice, oracle = events
    assert (root.username, root.source_ip, root.success, root.invalid_user) == ("root", "203.0.113.45", False, False)
    assert root.timestamp == datetime(2026, 11, 14, 10, 13, 0)
    assert admin.invalid_user and admin.username == "admin" and admin.is_attempt
    assert alice.success and alice.method == "publickey" and alice.timestamp.day == 4
    assert oracle.invalid_user and not oracle.is_attempt


def test_parses_ipv6_source():
    line = "Nov 14 10:13:00 web01 sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2"
    (event,) = parse_auth_log([line], year=2026)
    assert event.source_ip == "2001:db8::1"


def test_parses_combined_access_log():
    line = (
        '203.0.113.45 - - [14/Nov/2026:10:30:00 +0000] "GET /products?id=1 HTTP/1.1" 200 1234 '
        '"https://example.com/" "sqlmap/1.8"'
    )
    (req,) = parse_access_log([line])
    assert req.source_ip == "203.0.113.45"
    assert req.method == "GET" and req.path == "/products?id=1"
    assert req.status == 200 and req.size == 1234
    assert req.user_agent == "sqlmap/1.8"
    assert req.timestamp == datetime(2026, 11, 14, 10, 30, tzinfo=timezone.utc)


def test_parses_common_log_format_without_agent_and_dash_size():
    line = '10.0.0.1 - frank [14/Nov/2026:10:30:00 -0500] "GET / HTTP/1.0" 304 -'
    (req,) = parse_access_log([line])
    assert req.size == 0 and req.user_agent == "" and req.status == 304


def test_skips_garbage_lines():
    assert list(parse_access_log(["not a log line", ""])) == []
    assert list(parse_auth_log(["random text"], year=2026)) == []


def test_detect_format(tmp_path):
    from tests.conftest import SAMPLES

    assert detect_format((SAMPLES / "auth.log").read_text().splitlines()) == "auth"
    assert detect_format((SAMPLES / "access.log").read_text().splitlines()) == "access"
    with pytest.raises(ValueError):
        detect_format(["hello world"])
