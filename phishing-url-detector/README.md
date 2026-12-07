# phishdetect: Explainable Phishing URL Detector

A small, dependency-free Python tool that flags phishing URLs from the URL string alone and **explains every verdict**. It combines:

1. **Heuristic rules** that encode common phishing tradecraft (brand impersonation, typosquatting, IP hosts, `@` tricks, punycode homographs, abused TLDs, shorteners and more). Each rule adds points and a reason an analyst can read.
2. **A logistic regression model written from scratch** (no numpy or scikit-learn) and trained on 25 lexical features. Its weights live in a readable JSON file, and the detector reports which features pushed each score up.

The two scores are blended into a final verdict: `benign`, `suspicious` or `phishing`.

```text
$ python -m phishdetect scan http://paypal.com.secure-login.xyz/verify/account.php
[PHISHING] http://paypal.com.secure-login.xyz/verify/account.php
    score=0.85  heuristic=71/100  model=1.00
    +30 mentions 'paypal' on a domain that brand does not own
    +15 top-level domain '.xyz' is frequently abused
    +21 4 credential-themed keyword(s) such as login/verify/account
    +5 not served over HTTPS
    model leaned on: brand_impersonation, num_suspicious_keywords, suspicious_tld
```

## Why it is built this way

- **Offline and safe.** No DNS lookups, WHOIS queries or page fetches, so it never touches attacker infrastructure and runs the same way every time.
- **Explainable.** Security teams need to know *why* something was blocked. Every point in the heuristic score has a reason, and the model's top contributing features are listed.
- **No dependencies.** Standard library only, so it drops into a mail gateway, a SOAR playbook or a CI job without a dependency review.

## Quick start

```bash
cd phishing-url-detector
python -m phishdetect scan https://github.com/login "http://203.0.113.7:8080/office365/login.php"
python -m phishdetect scan --file data/demo_urls.list
python -m phishdetect scan --json https://bit.ly/3xYzAbC          # machine-readable
python -m phishdetect scan --fail-on phishing "$URL" || echo blocked  # exit 1 on a hit

# Optional: install as a command
pip install -e ".[dev]" && phishdetect scan example.com
```

Requires Python 3.10+.

### Train and evaluate

```bash
python scripts/generate_sample_data.py              # rebuild data/sample_urls.csv (deterministic)
python -m phishdetect evaluate data/sample_urls.csv  # 70/30 held-out split
python -m phishdetect train data/sample_urls.csv     # writes phishdetect/model.json
```

Held-out results on the bundled synthetic dataset (150 test URLs, seed 42):

| Approach            | Accuracy | Precision | Recall | F1    |
|---------------------|---------:|----------:|-------:|------:|
| Heuristics only     | 0.960    | 1.000     | 0.914  | 0.955 |
| Logistic regression | 0.980    | 0.959     | 1.000  | 0.979 |
| Combined detector   | 0.980    | 0.959     | 1.000  | 0.979 |

The heuristics are precise but miss some low-signal phish (compromised WordPress paths, bare shortener links). The model catches those at the cost of a few false positives, which are all `bit.ly` links. That trade is intended: a shortener hides its destination, so `suspicious` is the honest answer and the link should be expanded before it is trusted.

> These numbers come from synthetic data and will be optimistic. See [Limitations](#limitations).

## How it works

```
URL ──► parse_url ──► extract_features (25 numeric features)
                         │
              ┌──────────┴──────────┐
              ▼                     ▼
      heuristic_score         LogisticModel
      (0-100 + reasons)       (probability + top features)
              └──────────┬──────────┘
                         ▼
          score = 0.5·heuristic + 0.5·model
          ≥0.65 phishing · ≥0.35 suspicious · else benign
```

| Module | What it does |
|--------|--------------|
| `phishdetect/features.py` | URL parsing, registered-domain split (with common multi-label suffixes like `co.uk`), IP detection (including decimal and hex forms), Levenshtein and homoglyph typosquat checks, brand impersonation, entropy and lexical counts. |
| `phishdetect/heuristics.py` | Weighted rules that turn features into a 0-100 score with reasons. |
| `phishdetect/model.py` | Logistic regression with z-score standardisation, L2 regularisation and full-batch gradient descent; JSON save/load; precision/recall/F1 evaluation. |
| `phishdetect/detector.py` | Blends both scores into a `Verdict`. Falls back to heuristics alone when no model is present. |
| `phishdetect/cli.py` | `scan`, `train` and `evaluate` commands. |
| `scripts/generate_sample_data.py` | Seeded generator for the labelled dataset. |

### Selected features

| Feature | Catches |
|---------|---------|
| `brand_impersonation` | `paypal.com.secure-login.xyz`, `/office365/login.php` on a foreign host |
| `typosquat` | `paypa1.com`, `arnazon.com`, `rnicrosoft.com` (edit distance plus `0→o`, `1→l`, `rn→m` swaps) |
| `has_ip_host` | `http://192.0.2.10/`, `http://3232235777/`, `http://0xC0A80101/` |
| `has_at_symbol` | `http://paypal.com@evil.tk/`, where the real host is after the `@` |
| `has_punycode` | `xn--pypal-4ve.com`, Cyrillic `а` in `pаypal.com` |
| `suspicious_tld`, `is_shortener`, `is_free_hosting` | Cheap or anonymous infrastructure |
| `num_suspicious_keywords` | login, verify, account, wallet, invoice... |

Largest learned weights in the shipped model: `brand_impersonation` (+1.79), `is_shortener` (+1.19), `typosquat` (+1.02), `num_hyphens_host` (+0.86), `has_at_symbol` (+0.82).

## Sample data

- `data/sample_urls.csv`: 500 labelled URLs (250 benign, 250 phishing).
- `data/demo_urls.list`: a short mixed list for demos.

The phishing URLs are **synthetic**. They follow patterns from public phishing feeds, but the hostnames are generated, and IP examples use the reserved documentation ranges where hand-written. Do not visit them. The benign side includes hard negatives (real login pages, OAuth URLs, GitHub Pages sites, shortener links) so the model cannot simply learn "contains *login* means phishing".

## Tests

```bash
python -m pytest -q
```

58 tests cover feature extraction edge cases (IP encodings, punycode, word-boundary brand matching), heuristic scoring and capping, model determinism and persistence, metrics, and the CLI (`--json`, `--fail-on`, `--file`, `train`, `evaluate`).

## Limitations

- **Synthetic training data.** For a real deployment, retrain on live feeds such as [PhishTank](https://phishtank.org/), [OpenPhish](https://openphish.com/) or the [URLhaus](https://urlhaus.abuse.ch/) dataset, with benign URLs from the [Tranco](https://tranco-list.eu/) list, and expect lower scores.
- **Lexical only.** A phish on a clean, aged domain with an innocent path will pass. Production systems add domain age, certificate transparency, page content and visual similarity.
- **Hand-curated lists.** The brand list, suspicious TLDs and suffix list are small. `tldextract` and a larger brand list would improve coverage.
- **Typosquat false positives.** Real domains one edit away from a brand (for example `apples.com`) are flagged. An allowlist is the usual fix.

## Ideas for next steps

- URL expansion for shorteners (opt-in, sandboxed).
- Domain age and certificate transparency lookups as optional enrichers.
- A small web UI or browser extension on top of the `--json` output.
