"""Command-line interface.

    python -m phishdetect scan <url> [<url> ...] [--json] [--fail-on phishing]
    python -m phishdetect scan --file urls.txt
    python -m phishdetect train data/sample_urls.csv [--out phishdetect/model.json]
    python -m phishdetect evaluate data/sample_urls.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from pathlib import Path

from .detector import DEFAULT_MODEL_PATH, Detector
from .heuristics import heuristic_score
from .model import LogisticModel, evaluate

COLOURS = {"phishing": "\033[31m", "suspicious": "\033[33m", "benign": "\033[32m"}
RESET = "\033[0m"
SEVERITY = {"benign": 0, "suspicious": 1, "phishing": 2}


def load_dataset(path: str | Path) -> tuple[list[str], list[int]]:
    urls, labels = [], []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            urls.append(row["url"])
            labels.append(1 if row["label"].strip().lower() in ("1", "phishing") else 0)
    return urls, labels


def split(urls, labels, test_ratio=0.3, seed=42):
    idx = list(range(len(urls)))
    random.Random(seed).shuffle(idx)
    cut = int(len(idx) * (1 - test_ratio))
    tr, te = idx[:cut], idx[cut:]
    return ([urls[i] for i in tr], [labels[i] for i in tr],
            [urls[i] for i in te], [labels[i] for i in te])


def _load_detector(model_path: str | None, heuristics_only: bool) -> Detector:
    if heuristics_only:
        return Detector(model=None)
    if model_path:
        return Detector(model=LogisticModel.load(model_path))
    return Detector.default()


def cmd_scan(args) -> int:
    urls = list(args.urls)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            urls += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    if not urls:
        print("no URLs given", file=sys.stderr)
        return 2
    det = _load_detector(args.model, args.heuristics_only)
    verdicts = [det.scan(u) for u in urls]

    if args.json:
        print(json.dumps([v.to_dict() for v in verdicts], indent=2))
    else:
        colour = sys.stdout.isatty() and not args.no_color
        for v in verdicts:
            tag = v.label.upper()
            if colour:
                tag = f"{COLOURS[v.label]}{tag}{RESET}"
            prob = "n/a" if v.model_probability is None else f"{v.model_probability:.2f}"
            print(f"[{tag}] {v.url}")
            print(f"    score={v.score:.2f}  heuristic={v.heuristic_score}/100  model={prob}")
            for r in v.reasons:
                print(f"    {r}")
            if v.model_top_features:
                print(f"    model leaned on: {', '.join(v.model_top_features)}")

    if args.fail_on:
        worst = max(SEVERITY[v.label] for v in verdicts)
        return 1 if worst >= SEVERITY[args.fail_on] else 0
    return 0


def cmd_train(args) -> int:
    urls, labels = load_dataset(args.dataset)
    model = LogisticModel.train(urls, labels, epochs=args.epochs)
    out = Path(args.out)
    model.save(out)
    print(f"trained on {len(urls)} URLs -> {out}")
    return 0


def _fmt(name: str, m: dict) -> str:
    return (f"{name:<22} acc={m['accuracy']:.3f}  prec={m['precision']:.3f}  "
            f"rec={m['recall']:.3f}  f1={m['f1']:.3f}  "
            f"(tp={m['tp']} fp={m['fp']} tn={m['tn']} fn={m['fn']})")


def cmd_evaluate(args) -> int:
    urls, labels = load_dataset(args.dataset)
    tr_u, tr_y, te_u, te_y = split(urls, labels, args.test_ratio, args.seed)
    model = LogisticModel.train(tr_u, tr_y, epochs=args.epochs)
    heur = lambda u: int(heuristic_score(u).score >= 35)  # noqa: E731
    combined = Detector(model=model)
    print(f"train={len(tr_u)}  test={len(te_u)}  (held-out split, seed={args.seed})")
    print(_fmt("heuristics only", evaluate(heur, te_u, te_y)))
    print(_fmt("logistic regression", evaluate(model.predict, te_u, te_y)))
    print(_fmt("combined detector", evaluate(combined.is_phishing, te_u, te_y)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phishdetect", description="Explainable phishing URL detector")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="score one or more URLs")
    s.add_argument("urls", nargs="*")
    s.add_argument("-f", "--file", help="file with one URL per line")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--model", help=f"model JSON (default: {DEFAULT_MODEL_PATH.name})")
    s.add_argument("--heuristics-only", action="store_true")
    s.add_argument("--fail-on", choices=["suspicious", "phishing"],
                   help="exit 1 if any URL reaches this level (for CI / mail pipelines)")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=cmd_scan)

    t = sub.add_parser("train", help="train the logistic regression model")
    t.add_argument("dataset", help="CSV with url,label columns")
    t.add_argument("--out", default=str(DEFAULT_MODEL_PATH))
    t.add_argument("--epochs", type=int, default=800)
    t.set_defaults(func=cmd_train)

    e = sub.add_parser("evaluate", help="train/test split and report metrics")
    e.add_argument("dataset")
    e.add_argument("--test-ratio", type=float, default=0.3)
    e.add_argument("--seed", type=int, default=42)
    e.add_argument("--epochs", type=int, default=800)
    e.set_defaults(func=cmd_evaluate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
