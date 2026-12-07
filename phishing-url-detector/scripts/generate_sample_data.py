#!/usr/bin/env python3
"""Generate the synthetic labelled dataset in data/sample_urls.csv.

The phishing URLs are *synthetic*: they are built from patterns seen in
public phishing feeds (brand-in-subdomain, typosquats, IP hosts, shorteners,
compromised CMS paths...) but the hostnames are made up. Do not visit them.

The benign side mixes well-known sites with realistic paths, including
"hard negatives" such as real login pages and GitHub Pages sites, so the
model cannot just learn "contains the word login = phishing".

Usage:  python scripts/generate_sample_data.py [--n 250] [--seed 1337]
"""

from __future__ import annotations

import argparse
import csv
import random
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "data" / "sample_urls.csv"

BENIGN_SITES = [
    ("www.google.com", ["/search?q={w}", "/maps", "/", "/intl/en/about/"]),
    ("accounts.google.com", ["/signin/v2/identifier", "/ServiceLogin?service=mail"]),
    ("github.com", ["/{u}/{w}", "/{u}/{w}/pulls", "/login", "/{u}/{w}/blob/main/README.md"]),
    ("en.wikipedia.org", ["/wiki/{W}", "/wiki/Special:Random"]),
    ("www.amazon.com", ["/dp/B0{n}", "/gp/cart/view.html", "/s?k={w}"]),
    ("www.paypal.com", ["/signin", "/myaccount/summary", "/us/home"]),
    ("login.microsoftonline.com", ["/common/oauth2/v2.0/authorize?client_id={h}"]),
    ("outlook.live.com", ["/mail/0/inbox", "/owa/"]),
    ("www.linkedin.com", ["/in/{u}", "/feed/", "/jobs/view/{n}"]),
    ("stackoverflow.com", ["/questions/{n}/{w}-{w}", "/users/{n}/{u}"]),
    ("www.reddit.com", ["/r/{w}/comments/{h}/{w}_{w}", "/r/{w}/"]),
    ("news.ycombinator.com", ["/item?id={n}", "/news"]),
    ("www.bbc.co.uk", ["/news/{w}-{n}", "/sport"]),
    ("www.nytimes.com", ["/2026/03/12/technology/{w}-{w}.html"]),
    ("docs.python.org", ["/3/library/{w}.html", "/3/tutorial/"]),
    ("developer.mozilla.org", ["/en-US/docs/Web/{W}", "/en-US/docs/Web/API/{W}"]),
    ("www.youtube.com", ["/watch?v={h}", "/@{u}"]),
    ("medium.com", ["/@{u}/{w}-{w}-{h}"]),
    ("www.chase.com", ["/personal/checking", "/digital/login"]),
    ("www.netflix.com", ["/browse", "/login", "/title/{n}"]),
    ("www.apple.com", ["/iphone/", "/shop/buy-mac"]),
    ("support.apple.com", ["/en-us/{n}"]),
    ("www.dropbox.com", ["/s/{h}/{w}.pdf?dl=0", "/home"]),
    ("www.irs.gov", ["/payments", "/forms-pubs/about-form-1040"]),
    ("www.usps.com", ["/manage/", "/ship/"]),
    ("tools.usps.com", ["/go/TrackConfirmAction?tLabels=94{n}"]),
    ("www.coinbase.com", ["/signin", "/price/bitcoin"]),
    ("{u}.github.io", ["/", "/{w}/", "/blog/{w}-{w}.html"]),
    ("www.cloudflare.com", ["/learning/security/{w}/"]),
    ("owasp.org", ["/www-project-top-ten/", "/www-community/attacks/{W}"]),
    ("pypi.org", ["/project/{w}/"]),
    ("www.npmjs.com", ["/package/{w}"]),
    ("bit.ly", ["/{h}"]),  # hard negative: shorteners are mostly benign
    ("{w}{w}.com", ["/", "/about", "/contact", "/blog/{w}"]),
    ("shop.{w}{w}.co.uk", ["/products/{w}", "/basket"]),
]

BRANDS = ["paypal", "apple", "microsoft", "office365", "outlook", "amazon", "netflix",
          "chase", "wellsfargo", "coinbase", "metamask", "dhl", "usps", "docusign",
          "dropbox", "icloud", "binance", "steam", "facebook", "instagram"]
TYPOS = {
    "paypal": ["paypa1", "paypai", "paypall", "peypal", "pаypal"],
    "amazon": ["arnazon", "amaz0n", "amazom", "amazonn"],
    "microsoft": ["rnicrosoft", "micr0soft", "microsfot", "mircosoft"],
    "netflix": ["netfl1x", "netflx", "nettflix"],
    "google": ["g00gle", "gooogle", "googel"],
    "apple": ["app1e", "appIe", "aple"],
    "coinbase": ["c0inbase", "coinbse", "coinbasse"],
    "linkedin": ["linkedln", "llnkedin"],
    "facebook": ["faceb00k", "facebok", "faecbook"],
}
BAD_TLDS = ["xyz", "top", "tk", "ml", "ga", "click", "live", "icu", "support", "info", "com", "net", "online"]
WORDS = ["secure", "login", "verify", "account", "update", "confirm", "auth", "billing",
         "support", "service", "help", "recovery", "unlock", "wallet", "portal", "signin"]
FREE_HOSTS = ["000webhostapp.com", "weebly.com", "firebaseapp.com", "netlify.app",
              "web.app", "glitch.me", "ngrok-free.app", "pages.dev"]
SHORTENERS = ["bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "rb.gy"]
FILLER = ["river", "maple", "orbit", "lumen", "cedar", "pixel", "harbor", "nova",
          "atlas", "ember", "quartz", "willow", "summit", "delta", "aurora", "falcon"]
USERS = ["octocat", "jdoe", "alice-dev", "mkim", "sam_r", "pwnlab", "carla"]


def _fill(rng: random.Random, template: str) -> str:
    out = template
    while "{" in out:
        if "{w}" in out:
            out = out.replace("{w}", rng.choice(FILLER), 1)
        elif "{W}" in out:
            out = out.replace("{W}", rng.choice(FILLER).capitalize(), 1)
        elif "{u}" in out:
            out = out.replace("{u}", rng.choice(USERS), 1)
        elif "{n}" in out:
            out = out.replace("{n}", str(rng.randint(10000, 99999999)), 1)
        elif "{h}" in out:
            out = out.replace("{h}", "".join(rng.choices("abcdefghijkmnpqrstuvwxyzABCDEFGH23456789", k=rng.randint(6, 11))), 1)
        else:
            break
    return out


def benign(rng: random.Random) -> str:
    host, paths = rng.choice(BENIGN_SITES)
    scheme = "https" if rng.random() < 0.93 else "http"
    return f"{scheme}://{_fill(rng, host)}{_fill(rng, rng.choice(paths))}"


def phishing(rng: random.Random) -> str:
    brand = rng.choice(BRANDS)
    w1, w2 = rng.sample(WORDS, 2)
    tld = rng.choice(BAD_TLDS)
    filler = rng.choice(FILLER)
    scheme = "https" if rng.random() < 0.55 else "http"  # many kits use free TLS now
    path = rng.choice([
        f"/{w1}/{w2}.php", f"/{brand}/{w1}/index.html", f"/{w1}?session={_fill(rng, '{h}{h}')}",
        f"/wp-content/plugins/{filler}/{brand}/{w1}.php", f"/{w1}-{w2}/", "/",
        f"/{w1}/{w2}?email=victim%40example.com&id={_fill(rng, '{n}')}",
    ])
    pattern = rng.randrange(10)
    if pattern == 0:  # brand as a subdomain of an attacker domain
        host = f"{brand}.com.{w1}-{w2}.{tld}"
    elif pattern == 1:  # typosquat
        target = rng.choice(list(TYPOS))
        host = f"www.{rng.choice(TYPOS[target])}.{rng.choice(['com', 'net', tld])}"
    elif pattern == 2:  # raw IP
        host = ".".join(str(rng.randint(11, 223)) for _ in range(4))
        if rng.random() < 0.4:
            host += f":{rng.choice([8080, 8443, 8000, 2095])}"
    elif pattern == 3:  # hyphenated combo-squat
        host = f"{brand}-{w1}-{w2}.{tld}"
    elif pattern == 4:  # free hosting
        host = f"{brand}-{w1}-{_fill(rng, '{h}').lower()}.{rng.choice(FREE_HOSTS)}"
    elif pattern == 5:  # userinfo trick
        return f"{scheme}://{brand}.com@{filler}-{w1}.{tld}{path}"
    elif pattern == 6:  # shortener (destination hidden)
        return f"https://{rng.choice(SHORTENERS)}/{_fill(rng, '{h}')}"
    elif pattern == 7:  # compromised legit-looking site
        host = f"www.{filler}{rng.choice(FILLER)}.com"
        path = f"/wp-includes/{rng.choice(['js', 'css', 'images'])}/{brand}/{w1}/index.php"
    elif pattern == 8:  # punycode homograph
        host = rng.choice(["xn--pypal-4ve.com", "xn--80ak6aa92e.com", "xn--mcrosoft-5xa.com",
                           "xn--amazn-mye.com", "xn--appl-x4a.com"])
    else:  # deep random subdomains
        host = f"{w1}.{brand}.{_fill(rng, '{h}').lower()}.{filler}{rng.randint(10, 999)}.{tld}"
    return f"{scheme}://{host}{path}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=250, help="URLs per class")
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()

    rng = random.Random(args.seed)
    # dict.fromkeys de-duplicates while keeping generation order (deterministic).
    good = list(dict.fromkeys((benign(rng), 0) for _ in range(args.n * 3)))[: args.n]
    bad = list(dict.fromkeys((phishing(rng), 1) for _ in range(args.n * 3)))[: args.n]
    data = good + bad
    rng.shuffle(data)

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label"])
        for url, label in data:
            w.writerow([url, "phishing" if label else "benign"])
    print(f"wrote {len(data)} rows -> {args.out}")


if __name__ == "__main__":
    main()
