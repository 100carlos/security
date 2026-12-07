import gzip
import json

from log_analyzer.cli import main
from tests.conftest import SAMPLES

AUTH = str(SAMPLES / "auth.log")
ACCESS = str(SAMPLES / "access.log")


def test_auth_sample_end_to_end(capsys):
    assert main([AUTH, "--year", "2026", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in report["findings"]}
    assert {
        "ssh-brute-force",
        "ssh-password-spray",
        "ssh-distributed-brute-force",
        "ssh-user-enumeration",
        "ssh-success-after-failures",
    } <= rules
    # The legitimate admins on 10.0.x.x must never be flagged.
    assert not any(f["source_ip"].startswith("10.") for f in report["findings"])
    assert report["findings"][0]["severity"] == "CRITICAL"


def test_access_sample_end_to_end(capsys):
    assert main([ACCESS, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in report["findings"]}
    assert {
        "web-sql-injection",
        "web-cross-site-scripting",
        "web-path-traversal",
        "web-command-injection",
        "web-log4shell-jndi",
        "web-sensitive-file-probe",
        "web-scanner-user-agent",
        "web-error-burst",
        "web-login-brute-force",
    } <= rules
    assert not any(f["source_ip"].startswith("10.") for f in report["findings"])


def test_text_report_and_min_severity(capsys):
    assert main([AUTH, "--year", "2026", "--min-severity", "CRITICAL", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "[CRITICAL]" in out and "[HIGH]" not in out


def test_fail_on_exit_code(capsys):
    assert main([AUTH, "--year", "2026", "--fail-on", "CRITICAL", "-f", "csv"]) == 2
    assert capsys.readouterr().out.startswith("severity,rule,")


def test_gzip_and_output_file(tmp_path):
    gz = tmp_path / "auth.log.gz"
    gz.write_bytes(gzip.compress((SAMPLES / "auth.log").read_bytes()))
    out = tmp_path / "report.json"
    assert main([str(gz), "--year", "2026", "-f", "json", "-o", str(out)]) == 0
    assert json.loads(out.read_text())["finding_count"] > 0


def test_missing_file_and_unknown_format(tmp_path, capsys):
    assert main([str(tmp_path / "nope.log")]) == 1
    junk = tmp_path / "junk.log"
    junk.write_text("hello\nworld\n")
    assert main([str(junk)]) == 1
    assert "Unrecognised" in capsys.readouterr().err
