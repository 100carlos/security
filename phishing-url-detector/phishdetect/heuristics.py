"""Transparent rule-based scoring.

Each rule adds points and a human-readable reason, so every verdict can be
explained to an analyst. Weights were picked by hand from common phishing
tradecraft, then sanity-checked against the sample dataset.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .features import brand_impersonation, extract_features, parse_url, typosquat_target


@dataclass
class HeuristicResult:
    score: int  # 0-100
    reasons: list[str] = field(default_factory=list)


def heuristic_score(url: str) -> HeuristicResult:
    f = extract_features(url)
    p = parse_url(url)
    points = 0
    reasons: list[str] = []

    def hit(weight: int, reason: str) -> None:
        nonlocal points
        points += weight
        reasons.append(f"+{weight} {reason}")

    if f["has_ip_host"]:
        hit(30, "host is a raw IP address instead of a domain name")
    if f["has_at_symbol"]:
        hit(30, "'@' in the authority: the browser ignores everything before it")
    if f["typosquat"]:
        hit(35, f"domain looks like a typo of '{typosquat_target(p)}'")
    if f["brand_impersonation"]:
        hit(30, f"mentions '{brand_impersonation(p)}' on a domain that brand does not own")
    if f["has_punycode"]:
        hit(25, "internationalised (punycode) hostname, a common homoglyph trick")
    if f["suspicious_tld"]:
        hit(15, f"top-level domain '.{p.tld}' is frequently abused")
    if f["is_shortener"]:
        hit(15, "URL shortener hides the real destination")
    if f["is_free_hosting"]:
        hit(10, "hosted on a free subdomain platform")
    if f["num_subdomain_levels"] >= 3:
        hit(15, f"{int(f['num_subdomain_levels'])} subdomain levels")
    if f["num_hyphens_host"] >= 2:
        hit(10, f"{int(f['num_hyphens_host'])} hyphens in hostname")
    if f["nonstandard_port"]:
        hit(10, f"non-standard port {p.port}")
    if f["has_double_slash_path"]:
        hit(10, "'//' inside the path (possible redirect)")
    if f["sensitive_extension"]:
        hit(20, "links straight to an executable or archive")
    kw = int(f["num_suspicious_keywords"])
    if kw:
        weight = min(kw * 7, 21)
        hit(weight, f"{kw} credential-themed keyword(s) such as login/verify/account")
    if f["url_length"] > 100:
        hit(5, f"long URL ({int(f['url_length'])} chars)")
    if f["num_digits_host"] >= 5 and not f["has_ip_host"]:
        hit(5, "many digits in hostname")
    if not f["uses_https"]:
        hit(5, "not served over HTTPS")

    return HeuristicResult(score=min(points, 100), reasons=reasons)
