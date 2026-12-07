from datetime import datetime, timedelta, timezone

from log_analyzer.detectors import (
    Thresholds,
    densest_window,
    detect_brute_force,
    detect_error_bursts,
    detect_password_spray,
    detect_scanner_user_agents,
    detect_sensitive_file_probes,
    detect_success_after_failures,
    detect_targeted_account,
    detect_user_enumeration,
    detect_web_attacks,
    detect_web_login_brute_force,
)
from log_analyzer.models import AuthEvent, Severity, WebRequest

T0 = datetime(2026, 11, 14, 10, 0, 0)
T = Thresholds()


def fail(ip, user="root", sec=0, invalid=False, method="password"):
    return AuthEvent(T0 + timedelta(seconds=sec), "h", ip, user, False, invalid, method)


def ok(ip, user="root", sec=0):
    return AuthEvent(T0 + timedelta(seconds=sec), "h", ip, user, True)


def req(ip, path="/", status=200, method="GET", ua="Mozilla/5.0", sec=0):
    ts = T0.replace(tzinfo=timezone.utc) + timedelta(seconds=sec)
    return WebRequest(ts, ip, method, path, status, 0, "-", ua)


# --- sliding window -------------------------------------------------------


def test_densest_window_finds_largest_cluster():
    times = [0, 10, 20, 1000, 1001, 1002, 1003]
    items = [T0 + timedelta(seconds=s) for s in times]
    best = densest_window(items, lambda x: x, timedelta(seconds=60))
    assert len(best) == 4 and best[0] == T0 + timedelta(seconds=1000)


def test_densest_window_empty():
    assert densest_window([], lambda x: x, timedelta(seconds=1)) == []


# --- SSH ------------------------------------------------------------------


def test_brute_force_triggers_at_threshold():
    events = [fail("203.0.113.1", sec=i * 10) for i in range(5)]
    (f,) = detect_brute_force(events, T)
    assert f.rule == "ssh-brute-force" and f.count == 5 and f.severity == Severity.HIGH
    assert f.mitre.startswith("T1110")


def test_brute_force_below_threshold_is_quiet():
    assert detect_brute_force([fail("203.0.113.1", sec=i) for i in range(4)], T) == []


def test_brute_force_respects_window():
    # 6 failures but spread one every 2 minutes: never 5 inside a 5-minute window.
    events = [fail("203.0.113.1", sec=i * 120) for i in range(6)]
    assert detect_brute_force(events, T) == []
    assert detect_brute_force(events, Thresholds(window=timedelta(minutes=15)))


def test_bare_invalid_user_notices_do_not_double_count():
    events = [fail("198.51.100.1", f"u{i}", sec=i, invalid=True, method="none") for i in range(10)]
    assert detect_brute_force(events, T) == []
    assert detect_password_spray(events, T) == []
    assert detect_user_enumeration(events, T)


def test_password_spray_needs_distinct_users():
    same_user = [fail("198.51.100.1", "root", sec=i) for i in range(6)]
    assert detect_password_spray(same_user, T) == []
    many = [fail("198.51.100.1", f"user{i}", sec=i) for i in range(4)]
    (f,) = detect_password_spray(many, T)
    assert f.rule == "ssh-password-spray"


def test_targeted_account_from_many_ips():
    events = [fail(f"192.0.2.{i}", "deploy", sec=i * 600) for i in range(3)]
    (f,) = detect_targeted_account(events, T)
    assert "deploy" in f.title and f.source_ip.count(",") == 2


def test_user_enumeration():
    events = [fail("198.51.100.9", name, invalid=True) for name in ("admin", "test", "oracle")]
    (f,) = detect_user_enumeration(events, T)
    assert f.severity == Severity.MEDIUM


def test_success_after_failures_is_critical():
    events = [fail("203.0.113.99", "bob", sec=i) for i in range(3)] + [ok("203.0.113.99", "bob", sec=10)]
    (f,) = detect_success_after_failures(events, T)
    assert f.severity == Severity.CRITICAL and f.count == 4 and "bob" in f.title


def test_success_after_old_failures_is_ignored():
    events = [fail("203.0.113.99", "bob", sec=i) for i in range(3)] + [ok("203.0.113.99", "bob", sec=3600)]
    assert detect_success_after_failures(events, T) == []


def test_normal_login_is_clean():
    events = [fail("10.0.0.5", "alice"), ok("10.0.0.5", "alice", sec=5)]
    for detector in (detect_brute_force, detect_password_spray, detect_success_after_failures):
        assert detector(events, T) == []


# --- Web ------------------------------------------------------------------


def test_detects_url_encoded_sqli_and_escalates_on_2xx():
    blocked = detect_web_attacks([req("1.1.1.1", "/p?id=1%27%20OR%20%271%27%3D%271", 500)], T)
    assert blocked[0].title == "SQL injection attempt" and blocked[0].severity == Severity.HIGH
    served = detect_web_attacks([req("1.1.1.1", "/p?id=1%20UNION%20SELECT%20pw%20FROM%20users", 200)], T)
    assert served[0].severity == Severity.CRITICAL


def test_detects_other_payload_families():
    paths = {
        "Cross-site scripting": "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "Path traversal": "/dl?f=../../etc/passwd",
        "Command injection": "/ping?h=1;whoami",
        "Log4Shell / JNDI": "/?x=${jndi:ldap://x/a}",
    }
    for name, path in paths.items():
        titles = {f.title for f in detect_web_attacks([req("1.1.1.1", path, 400)], T)}
        assert f"{name} attempt" in titles, name


def test_benign_urls_are_not_flagged():
    benign = ["/", "/products/42", "/search?q=union+station", "/blog/select-the-best-shoes", "/a?b=c&d=e"]
    assert detect_web_attacks([req("10.0.0.1", p) for p in benign], T) == []


def test_sensitive_file_probe_exposure():
    (f,) = detect_sensitive_file_probes([req("1.1.1.1", "/.env", 200), req("1.1.1.1", "/.git/config", 403)], T)
    assert f.severity == Severity.HIGH and f.count == 2


def test_scanner_user_agent():
    (f,) = detect_scanner_user_agents([req("1.1.1.1", ua="sqlmap/1.8"), req("1.1.1.1", ua="Nikto/2.5")], T)
    assert "nikto" in f.description and "sqlmap" in f.description


def test_error_burst():
    events = [req("1.1.1.1", f"/w{i}", 404, sec=i) for i in range(10)]
    assert detect_error_bursts(events, T)
    assert detect_error_bursts(events[:9], T) == []


def test_web_login_brute_force_not_double_reported_as_error_burst():
    events = [req("1.1.1.1", "/login", 401, method="POST", sec=i) for i in range(12)]
    assert detect_web_login_brute_force(events, T)
    assert detect_error_bursts(events, T) == []
