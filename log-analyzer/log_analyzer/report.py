"""Render findings as a terminal report, JSON or CSV."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from collections.abc import Sequence

from .models import Finding, Severity

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
}
_RESET = "\033[0m"


def render_text(findings: Sequence[Finding], source: str, total_events: int, color: bool = False) -> str:
    out = io.StringIO()
    w = out.write
    w(f"Security log analysis: {source}\n")
    w(f"Parsed events: {total_events}   Findings: {len(findings)}\n")
    if findings:
        counts = Counter(f.severity for f in findings)
        summary = "  ".join(f"{s.name}: {counts[s]}" for s in sorted(counts, reverse=True))
        w(f"By severity: {summary}\n")
        top = Counter()
        for f in findings:
            for ip in f.source_ip.split(", "):
                top[ip] += 1
        w(
            "Top offending IPs: "
            + ", ".join(f"{ip} ({n} finding{'s' if n > 1 else ''})" for ip, n in top.most_common(5))
            + "\n"
        )
    w("=" * 72 + "\n")
    if not findings:
        w("No suspicious activity detected.\n")
    for i, f in enumerate(findings, 1):
        label = f"[{f.severity.name}]"
        if color:
            label = f"{_COLORS[f.severity]}{label}{_RESET}"
        w(f"\n{i}. {label} {f.title}\n")
        w(f"   Source:  {f.source_ip}\n")
        w(f"   When:    {f.first_seen:%Y-%m-%d %H:%M:%S} -> {f.last_seen:%Y-%m-%d %H:%M:%S}\n")
        w(f"   Events:  {f.count}\n")
        w(f"   Detail:  {f.description}\n")
        if f.mitre:
            w(f"   ATT&CK:  {f.mitre}\n")
        for line in f.evidence[:3]:
            w(f"     | {line[:150]}\n")
    return out.getvalue()


def render_json(findings: Sequence[Finding], source: str, total_events: int) -> str:
    return json.dumps(
        {
            "source": source,
            "parsed_events": total_events,
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
    )


def render_csv(findings: Sequence[Finding]) -> str:
    out = io.StringIO()
    fields = ["severity", "rule", "title", "source_ip", "first_seen", "last_seen", "count", "mitre", "description"]
    writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for f in findings:
        writer.writerow(f.to_dict())
    return out.getvalue()
