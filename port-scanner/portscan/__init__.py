"""portscan: a small, asyncio-based TCP connect port scanner for authorized use."""

from .scanner import PortResult, PortState, ScanReport, scan, scan_host
from .targets import AuthorizationError, expand_targets, parse_ports

__all__ = [
    "AuthorizationError",
    "PortResult",
    "PortState",
    "ScanReport",
    "expand_targets",
    "parse_ports",
    "scan",
    "scan_host",
]

__version__ = "0.1.0"
