from phishdetect.heuristics import heuristic_score


def test_clean_url_scores_low():
    r = heuristic_score("https://en.wikipedia.org/wiki/Phishing")
    assert r.score == 0
    assert r.reasons == []


def test_classic_phish_scores_high_with_reasons():
    r = heuristic_score("http://paypal.com.secure-login.xyz/verify/account.php")
    assert r.score >= 60
    joined = " ".join(r.reasons)
    assert "paypal" in joined
    assert ".xyz" in joined


def test_score_is_capped_at_100():
    url = ("http://paypal@1.2.3.4:8443//xn--pypal-4ve/login/verify/account/secure/"
           "update/confirm/" + "a" * 120 + "/payload.exe")
    assert heuristic_score(url).score == 100


def test_every_reason_has_points_prefix():
    for reason in heuristic_score("http://203.0.113.9/office365/login.php").reasons:
        assert reason.startswith("+")
