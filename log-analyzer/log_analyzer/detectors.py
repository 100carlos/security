"""Detection rules. Each detector takes parsed events and returns Findings.

Rules are mapped to MITRE ATT&CK techniques so findings can be triaged the
same way a SOC analyst would in a SIEM.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TypeVar
from urllib.parse import unquote_plus

from .models import AuthEvent, Finding, Severity, WebRequest

T = TypeVar("T")


@dataclass(frozen=True)
class Thresholds:
    """Tunable detection thresholds. Defaults suit a small internet-facing host."""

    window: timedelta = timedelta(minutes=5)
    brute_force_failures: int = 5
    spray_distinct_users: int = 4
    targeted_account_ips: int = 3
    enumeration_invalid_users: int = 3
    success_after_failures: int = 3
    web_error_burst: int = 10
    web_login_failures: int = 5


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def densest_window(items: Sequence[T], key: Callable[[T], datetime], window: timedelta) -> list[T]:
    """Return the largest run of items whose timestamps fit inside `window`.

    `items` must be sorted by `key`. Classic two-pointer sliding window, O(n).
    """
    best: list[T] = []
    start = 0
    for end in range(len(items)):
        while key(items[end]) - key(items[start]) > window:
            start += 1
        if end - start + 1 > len(best):
            best = list(items[start : end + 1])
    return best


def _group(events: Iterable[T], attr: str) -> dict[str, list[T]]:
    grouped: dict[str, list[T]] = defaultdict(list)
    for e in events:
        grouped[getattr(e, attr)].append(e)
    for v in grouped.values():
        v.sort(key=lambda e: e.timestamp)
    return grouped


def _evidence(events: Sequence, limit: int = 5) -> list[str]:
    return [e.raw for e in events[:limit] if e.raw]


# ---------------------------------------------------------------------------
# SSH / auth log detectors
# ---------------------------------------------------------------------------


def detect_brute_force(events: Sequence[AuthEvent], t: Thresholds) -> list[Finding]:
    """Many failed logins from one IP inside a short window."""
    findings = []
    failures = [e for e in events if not e.success and e.is_attempt]
    for ip, evs in _group(failures, "source_ip").items():
        burst = densest_window(evs, lambda e: e.timestamp, t.window)
        if len(burst) >= t.brute_force_failures:
            users = sorted({e.username for e in burst})
            findings.append(
                Finding(
                    rule="ssh-brute-force",
                    title="SSH brute-force attempt",
                    severity=Severity.HIGH,
                    source_ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(burst),
                    description=(
                        f"{len(burst)} failed logins within {_fmt(t.window)} "
                        f"targeting {', '.join(users[:5])}{'...' if len(users) > 5 else ''}"
                    ),
                    mitre="T1110.001 Brute Force: Password Guessing",
                    evidence=_evidence(burst),
                )
            )
    return findings


def detect_password_spray(events: Sequence[AuthEvent], t: Thresholds) -> list[Finding]:
    """One IP trying many different usernames (few passwords each)."""
    findings = []
    failures = [e for e in events if not e.success and e.is_attempt]
    for ip, evs in _group(failures, "source_ip").items():
        users = {e.username for e in evs}
        if len(users) >= t.spray_distinct_users:
            findings.append(
                Finding(
                    rule="ssh-password-spray",
                    title="Password spraying across accounts",
                    severity=Severity.HIGH,
                    source_ip=ip,
                    first_seen=evs[0].timestamp,
                    last_seen=evs[-1].timestamp,
                    count=len(evs),
                    description=f"Failed logins against {len(users)} distinct accounts: "
                    + ", ".join(sorted(users)[:8]),
                    mitre="T1110.003 Brute Force: Password Spraying",
                    evidence=_evidence(evs),
                )
            )
    return findings


def detect_targeted_account(events: Sequence[AuthEvent], t: Thresholds) -> list[Finding]:
    """One account attacked from many IPs (distributed brute force)."""
    findings = []
    failures = [e for e in events if not e.success and e.is_attempt and not e.invalid_user]
    for user, evs in _group(failures, "username").items():
        ips = sorted({e.source_ip for e in evs})
        if len(ips) >= t.targeted_account_ips:
            findings.append(
                Finding(
                    rule="ssh-distributed-brute-force",
                    title=f"Account '{user}' targeted from multiple IPs",
                    severity=Severity.HIGH,
                    source_ip=", ".join(ips),
                    first_seen=evs[0].timestamp,
                    last_seen=evs[-1].timestamp,
                    count=len(evs),
                    description=f"{len(evs)} failed logins for valid account '{user}' from {len(ips)} IPs",
                    mitre="T1110 Brute Force",
                    evidence=_evidence(evs),
                )
            )
    return findings


def detect_user_enumeration(events: Sequence[AuthEvent], t: Thresholds) -> list[Finding]:
    """Probing for usernames that do not exist on the host."""
    findings = []
    invalid = [e for e in events if e.invalid_user]
    for ip, evs in _group(invalid, "source_ip").items():
        users = {e.username for e in evs}
        if len(users) >= t.enumeration_invalid_users:
            evs = [e for e in evs if not e.is_attempt] or evs
            findings.append(
                Finding(
                    rule="ssh-user-enumeration",
                    title="Username enumeration",
                    severity=Severity.MEDIUM,
                    source_ip=ip,
                    first_seen=evs[0].timestamp,
                    last_seen=evs[-1].timestamp,
                    count=len(evs),
                    description=f"Attempts against {len(users)} non-existent users: " + ", ".join(sorted(users)[:8]),
                    mitre="T1589.001 Gather Victim Identity Information: Credentials",
                    evidence=_evidence(evs),
                )
            )
    return findings


def detect_success_after_failures(events: Sequence[AuthEvent], t: Thresholds) -> list[Finding]:
    """A successful login from an IP that just failed repeatedly: likely compromise."""
    findings = []
    for ip, evs in _group(events, "source_ip").items():
        failed: list[AuthEvent] = []
        for e in evs:
            if not e.is_attempt:
                continue
            if not e.success:
                failed.append(e)
                continue
            # Only failures close to the success are relevant.
            failed = [f for f in failed if e.timestamp - f.timestamp <= t.window]
            if len(failed) >= t.success_after_failures:
                findings.append(
                    Finding(
                        rule="ssh-success-after-failures",
                        title=f"Successful login as '{e.username}' after repeated failures",
                        severity=Severity.CRITICAL,
                        source_ip=ip,
                        first_seen=failed[0].timestamp,
                        last_seen=e.timestamp,
                        count=len(failed) + 1,
                        description=(
                            f"{len(failed)} failures followed by an accepted {e.method} login "
                            f"for '{e.username}'. Treat the account as compromised until verified."
                        ),
                        mitre="T1078 Valid Accounts",
                        evidence=_evidence(failed[-4:]) + [e.raw],
                    )
                )
            failed = []
    return findings


AUTH_DETECTORS = [
    detect_brute_force,
    detect_password_spray,
    detect_targeted_account,
    detect_user_enumeration,
    detect_success_after_failures,
]


# ---------------------------------------------------------------------------
# Web access log detectors
# ---------------------------------------------------------------------------

ATTACK_SIGNATURES: dict[str, re.Pattern[str]] = {
    "SQL injection": re.compile(
        r"(\bunion\b.+\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*or\s*'|--\s*$|;\s*drop\s+table|"
        r"\bsleep\s*\(|\bbenchmark\s*\(|information_schema)",
        re.IGNORECASE,
    ),
    "Cross-site scripting": re.compile(
        r"(<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*img[^>]+src|alert\s*\()", re.IGNORECASE
    ),
    "Path traversal": re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|c:\\windows)", re.IGNORECASE),
    "Command injection": re.compile(r"(;|\||`|\$\()\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh)\b", re.IGNORECASE),
    "Log4Shell / JNDI": re.compile(r"\$\{jndi:", re.IGNORECASE),
}

SENSITIVE_PATHS = re.compile(
    r"(/\.env\b|/\.git/|/\.svn/|/\.aws/|/wp-config\.php|/phpmyadmin|/server-status|"
    r"/\.htpasswd|/backup\.(zip|tar|sql)|/config\.(php|json|yml)|/id_rsa|/actuator)",
    re.IGNORECASE,
)

SCANNER_AGENTS = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|wpscan|nuclei|acunetix|"
    r"nessus|openvas|hydra|feroxbuster|ffuf|wfuzz)",
    re.IGNORECASE,
)

LOGIN_PATHS = re.compile(r"(login|signin|wp-login\.php|auth|session)", re.IGNORECASE)


def _is_login_failure(r: WebRequest) -> bool:
    return r.method == "POST" and bool(LOGIN_PATHS.search(r.path)) and r.status in (401, 403, 429)


def detect_web_attacks(requests: Sequence[WebRequest], t: Thresholds) -> list[Finding]:
    """Injection / traversal payloads in the request URL."""
    hits: dict[tuple[str, str], list[WebRequest]] = defaultdict(list)
    for r in requests:
        decoded = unquote_plus(unquote_plus(r.path))
        for name, sig in ATTACK_SIGNATURES.items():
            if sig.search(decoded):
                hits[(r.source_ip, name)].append(r)
    findings = []
    for (ip, name), evs in hits.items():
        evs.sort(key=lambda r: r.timestamp)
        succeeded = [r for r in evs if 200 <= r.status < 300]
        findings.append(
            Finding(
                rule="web-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"),
                title=f"{name} attempt",
                severity=Severity.CRITICAL if succeeded else Severity.HIGH,
                source_ip=ip,
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
                count=len(evs),
                description=f"{len(evs)} request(s) with {name.lower()} payloads"
                + (f"; {len(succeeded)} returned 2xx and should be investigated" if succeeded else ""),
                mitre="T1190 Exploit Public-Facing Application",
                evidence=_evidence(evs),
            )
        )
    return findings


def detect_sensitive_file_probes(requests: Sequence[WebRequest], t: Thresholds) -> list[Finding]:
    """Requests for secrets, VCS metadata, backups and admin panels."""
    findings = []
    probes = [r for r in requests if SENSITIVE_PATHS.search(r.path)]
    for ip, evs in _group(probes, "source_ip").items():
        exposed = [r for r in evs if 200 <= r.status < 300]
        findings.append(
            Finding(
                rule="web-sensitive-file-probe",
                title="Probing for sensitive files",
                severity=Severity.HIGH if exposed else Severity.MEDIUM,
                source_ip=ip,
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
                count=len(evs),
                description=f"Requested {len(evs)} sensitive path(s)"
                + (f"; {len(exposed)} were served (possible data exposure)" if exposed else ""),
                mitre="T1595.003 Active Scanning: Wordlist Scanning",
                evidence=_evidence(exposed or evs),
            )
        )
    return findings


def detect_scanner_user_agents(requests: Sequence[WebRequest], t: Thresholds) -> list[Finding]:
    """Known offensive tooling announcing itself in the User-Agent."""
    findings = []
    scans = [r for r in requests if SCANNER_AGENTS.search(r.user_agent)]
    for ip, evs in _group(scans, "source_ip").items():
        tools = sorted({SCANNER_AGENTS.search(r.user_agent).group(1).lower() for r in evs})
        findings.append(
            Finding(
                rule="web-scanner-user-agent",
                title="Automated vulnerability scanner",
                severity=Severity.MEDIUM,
                source_ip=ip,
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
                count=len(evs),
                description=f"{len(evs)} request(s) from tooling: {', '.join(tools)}",
                mitre="T1595.002 Active Scanning: Vulnerability Scanning",
                evidence=_evidence(evs),
            )
        )
    return findings


def detect_error_bursts(requests: Sequence[WebRequest], t: Thresholds) -> list[Finding]:
    """Many 4xx responses in a short window: directory brute forcing / fuzzing."""
    findings = []
    # Rejected login POSTs are reported by the login brute-force rule instead.
    errors = [r for r in requests if 400 <= r.status < 500 and not _is_login_failure(r)]
    for ip, evs in _group(errors, "source_ip").items():
        burst = densest_window(evs, lambda r: r.timestamp, t.window)
        if len(burst) >= t.web_error_burst:
            findings.append(
                Finding(
                    rule="web-error-burst",
                    title="Content discovery / fuzzing",
                    severity=Severity.MEDIUM,
                    source_ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(burst),
                    description=f"{len(burst)} client errors (4xx) within {_fmt(t.window)}",
                    mitre="T1595.003 Active Scanning: Wordlist Scanning",
                    evidence=_evidence(burst),
                )
            )
    return findings


def detect_web_login_brute_force(requests: Sequence[WebRequest], t: Thresholds) -> list[Finding]:
    """Repeated failed POSTs to a login endpoint."""
    findings = []
    attempts = [r for r in requests if _is_login_failure(r)]
    for ip, evs in _group(attempts, "source_ip").items():
        burst = densest_window(evs, lambda r: r.timestamp, t.window)
        if len(burst) >= t.web_login_failures:
            findings.append(
                Finding(
                    rule="web-login-brute-force",
                    title="Web login brute-force",
                    severity=Severity.HIGH,
                    source_ip=ip,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(burst),
                    description=f"{len(burst)} rejected login POSTs within {_fmt(t.window)}",
                    mitre="T1110 Brute Force",
                    evidence=_evidence(burst),
                )
            )
    return findings


WEB_DETECTORS = [
    detect_web_attacks,
    detect_sensitive_file_probes,
    detect_scanner_user_agents,
    detect_error_bursts,
    detect_web_login_brute_force,
]


def run_detectors(detectors, events, thresholds: Thresholds | None = None) -> list[Finding]:
    thresholds = thresholds or Thresholds()
    events = list(events)
    findings: list[Finding] = []
    for detector in detectors:
        findings.extend(detector(events, thresholds))
    findings.sort(key=lambda f: (-f.severity, f.first_seen))
    return findings


def _fmt(delta: timedelta) -> str:
    minutes = int(delta.total_seconds() // 60)
    return f"{minutes} min" if minutes else f"{int(delta.total_seconds())} s"
