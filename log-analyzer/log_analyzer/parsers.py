"""Parsers for Linux SSH auth logs and Apache/Nginx combined access logs."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from datetime import datetime

from .models import AuthEvent, WebRequest

# Syslog lines carry no year, so callers can supply one (defaults to current year).
_SYSLOG_PREFIX = r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s(?P<host>\S+)\ssshd\[\d+\]:\s"

_SSH_PATTERNS = [
    # Failed password for invalid user admin from 1.2.3.4 port 22 ssh2
    (
        re.compile(
            _SYSLOG_PREFIX + r"Failed (?P<method>password|publickey) for (?P<invalid>invalid user )?(?P<user>\S*) "
            r"from (?P<ip>[\d.:a-fA-F]+) port \d+"
        ),
        False,
    ),
    # Accepted password for alice from 1.2.3.4 port 22 ssh2
    (
        re.compile(
            _SYSLOG_PREFIX + r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
            r"from (?P<ip>[\d.:a-fA-F]+) port \d+"
        ),
        True,
    ),
    # Invalid user test from 1.2.3.4 port 22  (no password attempt yet)
    (
        re.compile(_SYSLOG_PREFIX + r"(?P<invalid>Invalid) user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)"),
        False,
    ),
]

_COMBINED = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: \S+)?" '
    r"(?P<status>\d{3}) (?P<size>\d+|-)"
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_auth_log(lines: Iterable[str], year: int | None = None) -> Iterator[AuthEvent]:
    """Yield AuthEvents from sshd lines. Unrelated lines are skipped."""
    year = year or datetime.now().year
    for line in lines:
        line = line.rstrip("\n")
        for pattern, success in _SSH_PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
            groups = m.groupdict()
            yield AuthEvent(
                timestamp=ts,
                host=m["host"],
                source_ip=m["ip"],
                username=m["user"] or "<empty>",
                success=success,
                invalid_user=bool(groups.get("invalid")),
                method=groups.get("method") or "none",
                raw=line,
            )
            break


def parse_access_log(lines: Iterable[str]) -> Iterator[WebRequest]:
    """Yield WebRequests from combined/common log format lines."""
    for line in lines:
        line = line.rstrip("\n")
        m = _COMBINED.match(line)
        if not m:
            continue
        yield WebRequest(
            timestamp=datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z"),
            source_ip=m["ip"],
            method=m["method"],
            path=m["path"],
            status=int(m["status"]),
            size=0 if m["size"] == "-" else int(m["size"]),
            referrer=m["ref"] or "",
            user_agent=m["ua"] or "",
            raw=line,
        )


def detect_format(lines: list[str]) -> str:
    """Guess whether a sample of lines is an 'auth' or 'access' log."""
    auth = sum(1 for _ in parse_auth_log(lines))
    web = sum(1 for _ in parse_access_log(lines))
    if auth == web == 0:
        raise ValueError("Unrecognised log format: expected sshd auth log or combined access log")
    return "auth" if auth >= web else "access"
