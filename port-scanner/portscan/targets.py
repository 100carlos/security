"""Parsing of port specifications and scan targets, plus the authorization guard."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

# A short list of commonly used TCP ports, used by ``--top``.
COMMON_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000,
    8080, 8443, 9000, 9200, 11211, 27017,
)

# Hard cap on how many hosts a single run may expand to, to avoid accidental sweeps.
MAX_HOSTS = 256


class AuthorizationError(ValueError):
    """Raised when a target is outside the ranges the scanner will touch by default."""


class TargetError(ValueError):
    """Raised when a target or port specification cannot be parsed."""


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec such as ``"22,80,8000-8010"`` into a sorted list of unique ports."""
    if not spec or not spec.strip():
        raise TargetError("port specification is empty")
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, _, hi_s = part.partition("-")
            lo, hi = _port(lo_s), _port(hi_s)
            if lo > hi:
                raise TargetError(f"invalid port range {part!r}: start is greater than end")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(_port(part))
    if not ports:
        raise TargetError("port specification is empty")
    return sorted(ports)


def _port(text: str) -> int:
    try:
        value = int(text.strip())
    except ValueError:
        raise TargetError(f"invalid port {text!r}") from None
    if not 1 <= value <= 65535:
        raise TargetError(f"port {value} is out of range (1-65535)")
    return value


@dataclass(frozen=True)
class Target:
    """A single host to scan: what the user typed and the address it resolved to."""

    name: str
    address: str


def is_authorized_by_default(address: str) -> bool:
    """Loopback and private (RFC 1918 / ULA / link-local) addresses are allowed without a flag."""
    ip = ipaddress.ip_address(address)
    return ip.is_loopback or ip.is_private or ip.is_link_local


def expand_targets(
    specs: list[str],
    *,
    allow_public: bool = False,
    resolver=socket.getaddrinfo,
) -> list[Target]:
    """Expand hostnames, IPs and CIDR blocks into a list of :class:`Target`.

    Public addresses raise :class:`AuthorizationError` unless ``allow_public`` is set,
    which the CLI only does when the user passes ``--i-have-permission``.
    """
    targets: list[Target] = []
    seen: set[str] = set()
    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        for target in _expand_one(spec, resolver):
            if target.address in seen:
                continue
            if not allow_public and not is_authorized_by_default(target.address):
                raise AuthorizationError(
                    f"{target.name} ({target.address}) is a public address. Only scan systems "
                    "you own or have written permission to test, then re-run with "
                    "--i-have-permission."
                )
            seen.add(target.address)
            targets.append(target)
            if len(targets) > MAX_HOSTS:
                raise TargetError(f"too many hosts (limit is {MAX_HOSTS} per run)")
    if not targets:
        raise TargetError("no targets given")
    return targets


def _expand_one(spec: str, resolver) -> list[Target]:
    if "/" in spec:
        try:
            network = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            raise TargetError(f"invalid CIDR block {spec!r}") from None
        if network.num_addresses > MAX_HOSTS + 2:
            raise TargetError(f"{spec} has too many addresses (limit is {MAX_HOSTS} per run)")
        hosts = list(network.hosts()) or [network.network_address]
        return [Target(str(h), str(h)) for h in hosts]
    try:
        return [Target(spec, str(ipaddress.ip_address(spec)))]
    except ValueError:
        pass
    try:
        infos = resolver(spec, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetError(f"could not resolve {spec!r}: {exc}") from None
    # Prefer IPv4 for predictability, fall back to the first result.
    infos = sorted(infos, key=lambda info: info[0] != socket.AF_INET)
    return [Target(spec, infos[0][4][0])]
