# Security Log Analyzer

A dependency-free Python CLI that reads **Linux SSH auth logs** and **Apache/Nginx access logs**
and flags the activity a SOC analyst would want to see first: brute-force logins, password
spraying, compromised accounts, injection attempts, vulnerability scanners and content
discovery. Every finding is tagged with a severity and a **MITRE ATT&CK** technique.

```
$ log-analyzer sample_logs/auth.log --year 2026 --min-severity HIGH
Security log analysis: sample_logs/auth.log
Parsed events: 91   Findings: 6
By severity: CRITICAL: 1  HIGH: 5
Top offending IPs: 203.0.113.99 (2 findings), 198.51.100.23 (2 findings), 203.0.113.45 (1 finding), 192.0.2.10 (1 finding), 192.0.2.150 (1 finding)
========================================================================

1. [CRITICAL] Successful login as 'bob' after repeated failures
   Source:  203.0.113.99
   When:    2026-11-14 15:02:00 -> 2026-11-14 15:02:40
   Events:  10
   Detail:  9 failures followed by an accepted password login for 'bob'. Treat the account as compromised until verified.
   ATT&CK:  T1078 Valid Accounts
     | Nov 14 15:02:23 web01 sshd[60871]: Failed password for bob from 203.0.113.99 port 51664 ssh2
     | Nov 14 15:02:26 web01 sshd[59704]: Failed password for bob from 203.0.113.99 port 36782 ssh2
     | Nov 14 15:02:32 web01 sshd[46665]: Failed password for bob from 203.0.113.99 port 31786 ssh2

2. [HIGH] SSH brute-force attempt
   Source:  203.0.113.45
   When:    2026-11-14 10:13:00 -> 2026-11-14 10:14:11
   Events:  30
   Detail:  30 failed logins within 5 min targeting root
   ATT&CK:  T1110.001 Brute Force: Password Guessing
...
```

## Why this project

Log review is the bread and butter of blue-team work, and most of it boils down to a few
questions: *who is hammering the login, did any of them get in, and what is probing the web
app?* This tool answers those questions in seconds on a single host, without standing up a
SIEM. It is also a compact, readable reference for how common detection rules actually work
(sliding-window correlation, signature matching, threshold tuning, false-positive control).

## Detections

### SSH (`/var/log/auth.log`, `/var/log/secure`)

| Rule | What it catches | Severity | ATT&CK |
|---|---|---|---|
| `ssh-brute-force` | ≥ 5 failed logins from one IP inside a 5-minute sliding window | High | T1110.001 |
| `ssh-password-spray` | One IP failing against ≥ 4 different accounts | High | T1110.003 |
| `ssh-distributed-brute-force` | One real account attacked from ≥ 3 different IPs (botnet, low-and-slow) | High | T1110 |
| `ssh-user-enumeration` | One IP probing ≥ 3 usernames that do not exist | Medium | T1589.001 |
| `ssh-success-after-failures` | A **successful** login right after ≥ 3 failures from the same IP | **Critical** | T1078 |

### Web (`access.log`, combined or common log format)

| Rule | What it catches | Severity | ATT&CK |
|---|---|---|---|
| `web-sql-injection` | `UNION SELECT`, `' OR 1=1`, `SLEEP()`, `DROP TABLE`, ... (URL-decoded) | High, **Critical** if answered 2xx | T1190 |
| `web-cross-site-scripting` | `<script>`, `onerror=`, `javascript:` | High / Critical | T1190 |
| `web-path-traversal` | `../`, `/etc/passwd`, `C:\Windows` | High / Critical | T1190 |
| `web-command-injection` | `;cat`, `\|whoami`, `$(curl ...)` | High / Critical | T1190 |
| `web-log4shell-jndi` | `${jndi:` lookups (CVE-2021-44228) | High / Critical | T1190 |
| `web-sensitive-file-probe` | `/.env`, `/.git/`, `wp-config.php`, `/.aws/`, backups | Medium, **High** if served | T1595.003 |
| `web-scanner-user-agent` | sqlmap, Nikto, Nuclei, gobuster, ffuf, WPScan, ... | Medium | T1595.002 |
| `web-error-burst` | ≥ 10 client errors (4xx) inside the window: directory brute forcing | Medium | T1595.003 |
| `web-login-brute-force` | ≥ 5 rejected `POST /login` (401/403/429) inside the window | High | T1110 |

Severity is raised when the evidence shows the attack **worked** (2xx response to an
injection, a secret file actually served, a login accepted after guessing). That is the
difference between noise and an incident.

## Quick start

Requires Python 3.10+. No third-party packages are needed to run it.

```bash
cd log-analyzer
python -m log_analyzer sample_logs/auth.log --year 2026
python -m log_analyzer sample_logs/access.log

# or install the `log-analyzer` command
pip install -e ".[dev]"
log-analyzer /var/log/auth.log
```

### Options

```
log-analyzer LOGFILE [-t auto|auth|access] [-f text|json|csv] [-o FILE]
             [--min-severity LOW|MEDIUM|HIGH|CRITICAL] [--window MIN] [--threshold N]
             [--year YYYY] [--fail-on SEVERITY] [--no-color]
```

| Option | Purpose |
|---|---|
| `LOGFILE` | Path to the log. `.gz` rotated logs work, and `-` reads stdin. |
| `-t/--type` | Force the log type; by default it is auto-detected. |
| `-f/--format` | `text` (coloured terminal report), `json` (for a SIEM or jq), or `csv` (for a spreadsheet). |
| `--min-severity` | Hide findings below a level. |
| `--window`, `--threshold` | Tune the correlation window (minutes) and the brute-force failure count. |
| `--year` | Syslog lines omit the year; set it when analysing old logs. |
| `--fail-on` | Exit with status `2` if any finding reaches this severity, so it can gate CI or alert from cron. |

### Examples

```bash
# Only what needs action today, as JSON
log-analyzer /var/log/auth.log --min-severity HIGH -f json | jq '.findings[].source_ip'

# Rotated logs, CSV for a spreadsheet
log-analyzer /var/log/nginx/access.log.2.gz -f csv -o reports/web.csv

# Nightly cron job that alerts on compromise
log-analyzer /var/log/auth.log --fail-on CRITICAL -o /tmp/ssh.txt || mail -s "SSH alert" soc@example.com < /tmp/ssh.txt
```

## Sample data

`sample_logs/` contains synthetic logs built by `scripts/generate_samples.py` (fixed seed, so
it is reproducible). They mix normal traffic from internal admins and users with these
scenarios:

* **auth.log**: a 30-attempt root brute force; username enumeration with spraying; a
  four-IP distributed attack on `deploy`; and a brute force that **succeeds** against `bob`.
* **access.log**: sqlmap SQL injection (one payload returns 200); gobuster directory busting
  that finds an exposed `/.env`; XSS, traversal, command injection and Log4Shell probes; web
  credential stuffing; and a Nuclei/WordPress scanner.

All attacker IPs are in the RFC 5737 documentation ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`) and internal users are in `10.0.0.0/8`, so no real host
is named. The tests assert that none of the legitimate `10.x` traffic is ever flagged.

## How it works

```
log file ──► parsers.py ──► AuthEvent / WebRequest ──► detectors.py ──► Finding ──► report.py
             (regex, tz-aware      (typed dataclasses)     (rules + ATT&CK)          (text/json/csv)
              timestamps, .gz)
```

* **Parsing** uses anchored regular expressions for sshd and combined log format, and skips
  anything it does not understand instead of crashing on it.
* **Correlation** uses an O(n) two-pointer sliding window (`densest_window`) per source IP,
  so a slow attacker spread over hours is not confused with a burst, and the reported
  time range is the densest burst.
* **De-duplication**: sshd writes both `Invalid user x` and `Failed password for invalid user x`
  for one attempt. Only the second counts as a password attempt, so the counts are not
  inflated. Rejected login POSTs are reported once as login brute force, not again as an
  error burst.
* **Signatures** are matched after double URL-decoding, so `%27%20OR%20%271%27%3D%271` is
  caught the same as `' OR '1'='1`.

## Tests

```bash
pip install -e ".[dev]"
pytest          # 31 tests: parsers, every detector (positive and negative cases), CLI end to end
ruff check .
```

## Limitations and next steps

* Signature rules are deliberately simple and can be evaded by an encoder-aware attacker; a
  WAF or a real IDS (Suricata, ModSecurity CRS) goes much further.
* Windows Security Event logs (4625/4624) and `journalctl -o json` input are natural next parsers.
* GeoIP or threat-intel enrichment (AbuseIPDB) and a follow mode (`tail -f`) for live
  monitoring would make it a lightweight fail2ban-style responder.

## License

MIT, see [LICENSE](LICENSE). This applies to the `log-analyzer/` folder only.
