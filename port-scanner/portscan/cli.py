"""Command line interface: ``python -m portscan`` or the ``portscan`` script."""

from __future__ import annotations

import argparse
import asyncio
import sys

from . import __version__
from .output import FORMATTERS
from .scanner import DEFAULT_TIMEOUT, scan
from .targets import COMMON_PORTS, AuthorizationError, TargetError, expand_targets, parse_ports

ETHICS_NOTICE = (
    "Only scan systems you own or have explicit, written permission to test. "
    "Unauthorized scanning may be illegal and may violate your provider's terms."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portscan",
        description="Asyncio TCP connect port scanner for authorized testing.",
        epilog=ETHICS_NOTICE,
    )
    parser.add_argument("targets", nargs="+", help="hostnames, IP addresses or CIDR blocks")
    ports = parser.add_mutually_exclusive_group()
    ports.add_argument("-p", "--ports", help="ports to scan, e.g. 22,80,8000-8100 (default: --top)")
    ports.add_argument("--top", action="store_true", help="scan a built-in list of common ports")
    parser.add_argument(
        "-t", "--timeout", type=float, default=DEFAULT_TIMEOUT,
        help=f"seconds per connection (default: {DEFAULT_TIMEOUT}; longer on Windows)",
    )
    parser.add_argument("-c", "--concurrency", type=int, default=200, help="max simultaneous connections (default: 200)")
    parser.add_argument("-b", "--banner", action="store_true", help="read a short service banner from open ports")
    parser.add_argument("-o", "--output", choices=sorted(FORMATTERS), default="table", help="output format")
    parser.add_argument("-a", "--all", action="store_true", dest="show_all", help="include closed and filtered ports")
    parser.add_argument(
        "--i-have-permission",
        action="store_true",
        help="allow public (non-private, non-loopback) targets you are authorized to scan",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.timeout <= 0:
        print("error: --timeout must be positive", file=sys.stderr)
        return 2
    if args.concurrency < 1:
        print("error: --concurrency must be at least 1", file=sys.stderr)
        return 2
    try:
        ports = parse_ports(args.ports) if args.ports else list(COMMON_PORTS)
        targets = expand_targets(args.targets, allow_public=args.i_have_permission)
    except AuthorizationError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3
    except TargetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.i_have_permission:
        print(f"note: {ETHICS_NOTICE}", file=sys.stderr)

    try:
        report = asyncio.run(
            scan(targets, ports, timeout=args.timeout, concurrency=args.concurrency, banner=args.banner)
        )
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130

    formatter = FORMATTERS[args.output]
    print(formatter(report, show_all=args.show_all))
    return 0
