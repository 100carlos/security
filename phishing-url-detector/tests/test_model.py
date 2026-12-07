import pytest

from phishdetect.model import LogisticModel, evaluate

BENIGN = [
    "https://github.com/octocat/hello-world",
    "https://en.wikipedia.org/wiki/Logistic_regression",
    "https://www.paypal.com/signin",
    "https://docs.python.org/3/library/urllib.html",
    "https://www.bbc.co.uk/news",
    "https://stackoverflow.com/questions/1/how",
]
PHISH = [
    "http://paypal.com.verify-account.xyz/login.php",
    "http://192.0.2.10:8080/office365/signin.php",
    "http://arnazon-secure-update.top/account",
    "http://apple.com@icloud-unlock.tk/verify",
    "http://login.microsoft.abc123.random77.ml/confirm",
    "http://netfl1x-billing.click/update",
]


@pytest.fixture(scope="module")
def model():
    return LogisticModel.train(BENIGN + PHISH, [0] * len(BENIGN) + [1] * len(PHISH), epochs=300)


def test_fits_training_data(model):
    for u in BENIGN:
        assert model.predict_proba(u) < 0.5, u
    for u in PHISH:
        assert model.predict_proba(u) > 0.5, u


def test_round_trip(tmp_path, model):
    path = tmp_path / "m.json"
    model.save(path)
    loaded = LogisticModel.load(path)
    url = PHISH[0]
    assert loaded.predict_proba(url) == pytest.approx(model.predict_proba(url))


def test_load_rejects_mismatched_features(tmp_path, model):
    data = model.to_dict()
    data["feature_names"] = ["something_else"]
    path = tmp_path / "bad.json"
    import json
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        LogisticModel.load(path)


def test_training_is_deterministic():
    y = [0] * len(BENIGN) + [1] * len(PHISH)
    a = LogisticModel.train(BENIGN + PHISH, y, epochs=50)
    b = LogisticModel.train(BENIGN + PHISH, y, epochs=50)
    assert a.weights == b.weights


def test_train_rejects_bad_input():
    with pytest.raises(ValueError):
        LogisticModel.train([], [])


def test_top_contributions_explain_a_phish(model):
    names = [n for n, _ in model.top_contributions(PHISH[1], k=5)]
    assert "has_ip_host" in names


def test_evaluate_metrics():
    m = evaluate(lambda u: int("bad" in u), ["bad1", "bad2", "ok", "bad3"], [1, 0, 0, 1])
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (2, 1, 1, 0)
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == 1.0
