"""Formatting a :class:`ScanReport` as a table, JSON or CSV."""

from __future__ import annotations

import csv
import io
import json

from .scanner import PortState, ScanReport


def to_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def to_csv(report: ScanReport, *, show_all: bool = False) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["target", "address", "port", "state", "service", "banner", "latency_ms"])
    for host in report.hosts:
        for p in host.ports:
            if show_all or p.state is PortState.OPEN:
                writer.writerow([
                    host.target, host.address, p.port, p.state.value,
                    p.service, p.banner, "" if p.latency_ms is None else p.latency_ms,
                ])
    return buf.getvalue()


def to_table(report: ScanReport, *, show_all: bool = False) -> str:
    lines: list[str] = []
    for host in report.hosts:
        label = host.target if host.target == host.address else f"{host.target} ({host.address})"
        lines.append(f"Scan report for {label}")
        rows = [p for p in host.ports if show_all or p.state is PortState.OPEN]
        if not rows:
            lines.append(f"  All {len(host.ports)} scanned ports are closed or filtered.")
        else:
            lines.append(f"  {'PORT':<10}{'STATE':<10}{'SERVICE':<14}BANNER")
            for p in rows:
                lines.append(
                    f"  {str(p.port) + '/tcp':<10}{p.state.value:<10}{p.service or '-':<14}{p.banner}"
                    .rstrip()
                )
            hidden = len(host.ports) - len(rows)
            if hidden:
                lines.append(f"  ({hidden} closed or filtered ports not shown)")
        lines.append("")
    total_open = sum(len(h.open_ports) for h in report.hosts)
    lines.append(
        f"Done: {len(report.hosts)} host(s), {report.ports_scanned} port(s) each, "
        f"{total_open} open, in {report.duration_s:.2f}s"
    )
    return "\n".join(lines)


FORMATTERS = {"table": to_table, "json": lambda r, **_: to_json(r), "csv": to_csv}
