import json
from pathlib import Path

import pytest

from phishdetect import Detector
from phishdetect.cli import load_dataset, main

DATA = Path(__file__).resolve().parent.parent / "data" / "sample_urls.csv"


@pytest.fixture(scope="module")
def detector():
    return Detector.default()


def test_shipped_model_is_loaded(detector):
    assert detector.model is not None


@pytest.mark.parametrize(
    "url",
    [
        "https://www.paypal.com/signin",
        "https://github.com/login",
        "https://accounts.google.com/signin/v2/identifier",
        "https://en.wikipedia.org/wiki/Phishing",
    ],
)
def test_real_login_pages_are_benign(detector, url):
    assert detector.scan(url).label == "benign"


@pytest.mark.parametrize(
    "url",
    [
        "http://paypal.com.secure-login.xyz/verify/account.php",
        "http://203.0.113.7:8080/office365/login.php",
        "http://apple.com@icloud-unlock.tk/verify",
        "https://www.paypa1.com/signin/confirm",
    ],
)
def test_obvious_phish_are_flagged(detector, url):
    assert detector.scan(url).label == "phishing"


def test_heuristics_only_fallback():
    v = Detector(model=None).scan("http://192.0.2.1/login")
    assert v.model_probability is None
    assert v.label in {"suspicious", "phishing"}


def test_sample_dataset_is_balanced():
    urls, labels = load_dataset(DATA)
    assert len(urls) >= 400
    assert abs(sum(labels) - len(labels) / 2) <= 1


def test_shipped_model_accuracy_on_sample_data(detector):
    urls, labels = load_dataset(DATA)
    correct = sum(detector.is_phishing(u) == y for u, y in zip(urls, labels))
    assert correct / len(urls) > 0.9


def test_cli_json_output(capsys):
    assert main(["scan", "--json", "https://github.com/"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out[0]["label"] == "benign"
    assert set(out[0]) >= {"url", "label", "score", "reasons"}


def test_cli_fail_on_sets_exit_code(capsys):
    assert main(["scan", "--fail-on", "phishing", "http://paypal.com.verify-login.xyz/a.php"]) == 1
    assert main(["scan", "--fail-on", "phishing", "https://github.com/"]) == 0


def test_cli_scan_file(tmp_path, capsys):
    f = tmp_path / "urls.txt"
    f.write_text("# comment\nhttps://github.com/\n\nhttp://192.0.2.5/login\n")
    assert main(["scan", "--file", str(f), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert out.count("[") >= 2


def test_cli_train_and_evaluate(tmp_path, capsys):
    out = tmp_path / "model.json"
    assert main(["train", str(DATA), "--out", str(out), "--epochs", "50"]) == 0
    assert out.exists()
    assert main(["evaluate", str(DATA), "--epochs", "50"]) == 0
    assert "combined detector" in capsys.readouterr().out
