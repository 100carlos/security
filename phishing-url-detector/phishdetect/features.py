"""Lexical feature extraction for URLs.

Everything here works offline on the URL string alone: no DNS, WHOIS or
page fetches. That keeps the detector fast, safe to run on untrusted input,
and deterministic for tests.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

# A small slice of the Public Suffix List: enough to find the registered
# domain for the common multi-label suffixes. Swap in `tldextract` for
# production use.
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "co.in", "com.br", "com.mx", "com.cn", "com.tr",
    "co.za", "com.sg", "github.io", "herokuapp.com", "firebaseapp.com",
    "web.app", "netlify.app", "vercel.app", "pages.dev", "blogspot.com",
}

# TLDs that show up disproportionately in abuse reports (cheap or free
# registration, or easily confused with file extensions).
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click",
    "country", "kim", "work", "rest", "fit", "support", "loan", "men",
    "date", "racing", "review", "live", "icu", "buzz", "cam", "monster",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id",
}

# Hosting platforms where anyone can publish under a shared domain.
FREE_HOSTING = {
    "github.io", "herokuapp.com", "firebaseapp.com", "web.app",
    "netlify.app", "vercel.app", "pages.dev", "blogspot.com",
    "000webhostapp.com", "weebly.com", "wixsite.com", "glitch.me",
    "repl.co", "ngrok.io", "ngrok-free.app",
}

# Brands commonly impersonated, mapped to the registered domains they own.
BRANDS = {
    "paypal": {"paypal.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com"},
    "office365": {"office.com", "microsoft.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com"},
    "google": {"google.com", "googleusercontent.com", "googleapis.com", "youtube.com"},
    "gmail": {"gmail.com", "google.com"},
    "amazon": {"amazon.com", "amazon.co.uk"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "irs": {"irs.gov"},
}

SUSPICIOUS_KEYWORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "account", "update", "secure", "security", "confirm", "banking",
    "password", "credential", "wallet", "unlock", "suspended", "billing",
    "invoice", "webscr", "authenticate", "recover", "support", "alert",
)

# Characters attackers swap in to make a brand look right at a glance.
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})

SENSITIVE_EXTENSIONS = (".exe", ".scr", ".zip", ".rar", ".js", ".vbs", ".apk", ".msi", ".iso")


@dataclass(frozen=True)
class ParsedURL:
    raw: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    fragment: str
    userinfo: str
    registered_domain: str
    subdomain: str
    tld: str


def _normalise(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def is_ip_host(host: str) -> bool:
    """True for dotted IPv4, IPv6, and the integer / hex IPv4 forms browsers accept."""
    if not host:
        return False
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", h, re.I):
        return True
    return bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){1,3}", h, re.I))


def split_domain(host: str) -> tuple[str, str, str]:
    """Return (subdomain, registered_domain, tld) for a hostname."""
    if not host or is_ip_host(host):
        return "", host, ""
    labels = host.split(".")
    if len(labels) == 1:
        return "", host, ""
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        reg = ".".join(labels[-3:])
        sub = ".".join(labels[:-3])
        tld = last_two
    else:
        reg = last_two
        sub = ".".join(labels[:-2])
        tld = labels[-1]
    return sub, reg, tld


def parse_url(url: str) -> ParsedURL:
    norm = _normalise(url)
    parts = urlsplit(norm)
    netloc = parts.netloc
    userinfo = ""
    if "@" in netloc:
        userinfo, _, netloc = netloc.rpartition("@")
    host = parts.hostname or ""
    try:
        port = parts.port
    except ValueError:
        port = None
    sub, reg, tld = split_domain(host)
    return ParsedURL(
        raw=url,
        scheme=parts.scheme.lower(),
        host=host,
        port=port,
        path=parts.path,
        query=parts.query,
        fragment=parts.fragment,
        userinfo=userinfo,
        registered_domain=reg,
        subdomain=sub,
        tld=tld,
    )


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _owned_by_brand(reg: str, brand: str) -> bool:
    return reg in BRANDS[brand]


def brand_impersonation(p: ParsedURL) -> str | None:
    """Brand named in the subdomain, path or a hyphenated domain it does not own."""
    reg_label = p.registered_domain.split(".")[0]
    haystack = " ".join([p.subdomain, reg_label, unquote(p.path), p.query]).lower()
    for brand in BRANDS:
        if _mentions(haystack, brand) and not _owned_by_brand(p.registered_domain, brand):
            # The brand label itself on another TLD (paypal.xyz) also counts.
            return brand
    return None


def _mentions(text: str, brand: str) -> bool:
    # Short names ("irs", "dhl", "chase") need word boundaries so that
    # "first" or "purchase" don't count; longer ones may be glued to other
    # words, as in "paypalsecure".
    if len(brand) <= 5:
        return re.search(rf"(?<![a-z]){re.escape(brand)}(?![a-z])", text) is not None
    return brand in text


def typosquat_target(p: ParsedURL) -> str | None:
    """Brand whose domain label is 1-2 edits (or a homoglyph swap) away from ours."""
    if not p.registered_domain or is_ip_host(p.host):
        return None
    label = p.registered_domain.split(".")[0].lower()
    if len(label) < 4:
        return None
    deglyphed = label.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    for brand, owned in BRANDS.items():
        if p.registered_domain in owned:
            return None
    for brand in BRANDS:
        if label == brand:
            continue  # exact brand label on a foreign TLD is brand_impersonation's job
        if deglyphed == brand:
            return brand
        max_edits = 1 if len(brand) <= 5 else 2
        if levenshtein(label, brand) <= max_edits:
            return brand
    return None


FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "num_dots_host",
    "num_subdomain_levels",
    "num_hyphens_host",
    "num_digits_host",
    "digit_ratio_url",
    "host_entropy",
    "num_query_params",
    "num_percent_encoded",
    "num_special_chars",
    "has_ip_host",
    "has_at_symbol",
    "has_double_slash_path",
    "uses_https",
    "nonstandard_port",
    "suspicious_tld",
    "is_shortener",
    "is_free_hosting",
    "has_punycode",
    "brand_impersonation",
    "typosquat",
    "num_suspicious_keywords",
    "sensitive_extension",
]


def extract_features(url: str) -> dict[str, float]:
    """Return an ordered dict of numeric features (see FEATURE_NAMES)."""
    p = parse_url(url)
    raw = p.raw.strip()
    lower = unquote(raw).lower()
    host = p.host.lower()
    host_is_ip = is_ip_host(host)

    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower)

    feats = {
        "url_length": len(raw),
        "host_length": len(host),
        "path_length": len(p.path),
        "num_dots_host": host.count("."),
        "num_subdomain_levels": len(p.subdomain.split(".")) if p.subdomain else 0,
        "num_hyphens_host": host.count("-"),
        "num_digits_host": sum(ch.isdigit() for ch in host),
        "digit_ratio_url": sum(ch.isdigit() for ch in raw) / max(len(raw), 1),
        "host_entropy": shannon_entropy(host),
        "num_query_params": len(parse_qsl(p.query, keep_blank_values=True)),
        "num_percent_encoded": raw.count("%"),
        "num_special_chars": sum(raw.count(c) for c in "~_=&;!*'()+,"),
        "has_ip_host": float(host_is_ip),
        "has_at_symbol": float(bool(p.userinfo)),
        "has_double_slash_path": float("//" in p.path),
        "uses_https": float(p.scheme == "https"),
        "nonstandard_port": float(p.port not in (None, 80, 443)),
        "suspicious_tld": float(p.tld.split(".")[-1] in SUSPICIOUS_TLDS),
        "is_shortener": float(p.registered_domain in URL_SHORTENERS or host in URL_SHORTENERS),
        "is_free_hosting": float(
            any(host == d or host.endswith("." + d) for d in FREE_HOSTING)
        ),
        "has_punycode": float("xn--" in host or any(ord(ch) > 127 for ch in host)),
        "brand_impersonation": float(brand_impersonation(p) is not None),
        "typosquat": float(typosquat_target(p) is not None),
        "num_suspicious_keywords": keyword_hits,
        "sensitive_extension": float(p.path.lower().endswith(SENSITIVE_EXTENSIONS)),
    }
    return {name: float(feats[name]) for name in FEATURE_NAMES}


def feature_vector(url: str) -> list[float]:
    feats = extract_features(url)
    return [feats[name] for name in FEATURE_NAMES]
