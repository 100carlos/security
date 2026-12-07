"""The asyncio TCP connect scanner."""

from __future__ import annotations

import asyncio
import errno
import socket
import sys
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Iterable

from .targets import Target


# Windows retries a SYN that was answered with RST for about two seconds before it
# reports "connection refused", so a shorter timeout would mislabel closed ports as
# filtered there.
DEFAULT_TIMEOUT = 3.0 if sys.platform == "win32" else 1.0

# ECONNREFUSED on POSIX; WSAECONNREFUSED and ERROR_CONNECTION_REFUSED on Windows.
_REFUSED_WINERRORS = {10061, 1225}


class PortState(str, Enum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass
class PortResult:
    port: int
    state: PortState
    service: str = ""
    banner: str = ""
    latency_ms: float | None = None


@dataclass
class HostResult:
    target: str
    address: str
    ports: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state is PortState.OPEN]


@dataclass
class ScanReport:
    hosts: list[HostResult]
    started_at: float
    duration_s: float
    ports_scanned: int

    def to_dict(self) -> dict:
        data = asdict(self)
        for host in data["hosts"]:
            for port in host["ports"]:
                port["state"] = port["state"].value
        return data


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


async def _grab_banner(reader: asyncio.StreamReader, timeout: float) -> str:
    try:
        data = await asyncio.wait_for(reader.read(256), timeout)
    except (asyncio.TimeoutError, OSError):
        return ""
    text = data.decode("utf-8", errors="replace")
    return " ".join(text.split())[:120]


async def probe(
    address: str,
    port: int,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    banner: bool = False,
) -> PortResult:
    """Attempt a full TCP handshake with ``address:port`` and classify the result."""
    start = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, port), timeout
        )
    except asyncio.TimeoutError:
        return PortResult(port, PortState.FILTERED, service_name(port))
    except ConnectionRefusedError:
        return PortResult(port, PortState.CLOSED, service_name(port))
    except OSError as exc:
        # Unreachable networks and similar errors mean we could not tell.
        refused = exc.errno == errno.ECONNREFUSED or getattr(exc, "winerror", None) in _REFUSED_WINERRORS
        state = PortState.CLOSED if refused else PortState.FILTERED
        return PortResult(port, state, service_name(port))

    latency = round((time.perf_counter() - start) * 1000, 2)
    text = await _grab_banner(reader, timeout) if banner else ""
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return PortResult(port, PortState.OPEN, service_name(port), text, latency)


async def scan_host(
    target: Target,
    ports: Iterable[int],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = 200,
    banner: bool = False,
    semaphore: asyncio.Semaphore | None = None,
) -> HostResult:
    sem = semaphore or asyncio.Semaphore(concurrency)

    async def bounded(port: int) -> PortResult:
        async with sem:
            return await probe(target.address, port, timeout=timeout, banner=banner)

    results = await asyncio.gather(*(bounded(p) for p in ports))
    return HostResult(target.name, target.address, sorted(results, key=lambda r: r.port))


async def scan(
    targets: list[Target],
    ports: list[int],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = 200,
    banner: bool = False,
) -> ScanReport:
    """Scan every port on every target, sharing one concurrency limit across hosts."""
    if concurrency < 1:
        raise ValueError("concurrency must be at least 1")
    started = time.time()
    t0 = time.perf_counter()
    sem = asyncio.Semaphore(concurrency)
    hosts = await asyncio.gather(
        *(
            scan_host(t, ports, timeout=timeout, banner=banner, semaphore=sem)
            for t in targets
        )
    )
    return ScanReport(list(hosts), started, round(time.perf_counter() - t0, 3), len(ports))
