"""Command-line entry point: `python -m log_analyzer <logfile> [options]`."""

from __future__ import annotations

import argparse
import gzip
import sys
from datetime import timedelta
from pathlib import Path

from . import __version__
from .detectors import AUTH_DETECTORS, WEB_DETECTORS, Thresholds, run_detectors
from .models import Severity
from .parsers import detect_format, parse_access_log, parse_auth_log
from .report import render_csv, render_json, render_text


def _read_lines(path: str) -> list[str]:
    if path == "-":
        return sys.stdin.readlines()
    p = Path(path)
    opener = gzip.open if p.suffix == ".gz" else open
    with opener(p, "rt", encoding="utf-8", errors="replace") as fh:
        return fh.readlines()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Detect brute-force logins and suspicious web activity in auth and access logs.",
    )
    ap.add_argument("logfile", help="Path to log file (.gz supported) or '-' for stdin")
    ap.add_argument("-t", "--type", choices=["auto", "auth", "access"], default="auto", help="Log type (default: auto)")
    ap.add_argument("-f", "--format", choices=["text", "json", "csv"], default="text", help="Output format")
    ap.add_argument("-o", "--output", help="Write report to this file instead of stdout")
    ap.add_argument(
        "--min-severity", choices=[s.name for s in Severity], default="LOW", help="Hide findings below this level"
    )
    ap.add_argument("--window", type=int, default=5, help="Correlation window in minutes (default: 5)")
    ap.add_argument("--threshold", type=int, default=5, help="Failed logins that count as brute force (default: 5)")
    ap.add_argument("--year", type=int, help="Year for syslog timestamps (they omit it; default: current year)")
    ap.add_argument("--no-color", action="store_true", help="Disable ANSI colours")
    ap.add_argument(
        "--fail-on",
        choices=[s.name for s in Severity],
        help="Exit with status 2 if any finding is at or above this severity (useful in CI/cron)",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        lines = _read_lines(args.logfile)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    log_type = args.type
    if log_type == "auto":
        try:
            log_type = detect_format(lines[:500])
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

    thresholds = Thresholds(window=timedelta(minutes=args.window), brute_force_failures=args.threshold)
    if log_type == "auth":
        events = list(parse_auth_log(lines, year=args.year))
        findings = run_detectors(AUTH_DETECTORS, events, thresholds)
    else:
        events = list(parse_access_log(lines))
        findings = run_detectors(WEB_DETECTORS, events, thresholds)

    floor = Severity[args.min_severity]
    findings = [f for f in findings if f.severity >= floor]

    if args.format == "json":
        report = render_json(findings, args.logfile, len(events))
    elif args.format == "csv":
        report = render_csv(findings)
    else:
        color = not args.no_color and not args.output and sys.stdout.isatty()
        report = render_text(findings, args.logfile, len(events), color=color)

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"Report written to {args.output} ({len(findings)} findings)", file=sys.stderr)
    else:
        sys.stdout.write(report if report.endswith("\n") else report + "\n")

    if args.fail_on and any(f.severity >= Severity[args.fail_on] for f in findings):
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
