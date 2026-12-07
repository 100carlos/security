import pytest

from phishdetect.features import (
    FEATURE_NAMES,
    extract_features,
    is_ip_host,
    levenshtein,
    parse_url,
    split_domain,
)


def test_feature_vector_has_every_named_feature():
    feats = extract_features("https://example.com/")
    assert list(feats) == FEATURE_NAMES
    assert all(isinstance(v, float) for v in feats.values())


def test_scheme_is_optional():
    assert parse_url("example.com/path").host == "example.com"


@pytest.mark.parametrize(
    "host, expected",
    [
        ("www.paypal.com", ("www", "paypal.com", "com")),
        ("a.b.evil.xyz", ("a.b", "evil.xyz", "xyz")),
        ("news.bbc.co.uk", ("news", "bbc.co.uk", "co.uk")),
        ("me.github.io", ("", "me.github.io", "github.io")),
        ("localhost", ("", "localhost", "")),
    ],
)
def test_split_domain(host, expected):
    assert split_domain(host) == expected


@pytest.mark.parametrize(
    "host, expected",
    [
        ("192.168.1.1", True),
        ("3232235777", True),       # decimal form of 192.168.1.1
        ("0xC0A80101", True),       # hex form
        ("0xc0.0xa8.1.1", True),    # mixed dotted form
        ("[::1]", True),
        ("example.com", False),
        ("1password.com", False),
    ],
)
def test_ip_detection(host, expected):
    assert is_ip_host(host) is expected


def test_levenshtein():
    assert levenshtein("paypal", "paypal") == 0
    assert levenshtein("paypa1", "paypal") == 1
    assert levenshtein("kitten", "sitting") == 3


@pytest.mark.parametrize(
    "url",
    ["https://paypa1.com/", "https://arnazon.com/", "https://rnicrosoft.com/", "https://g00gle.com/"],
)
def test_typosquats_detected(url):
    assert extract_features(url)["typosquat"] == 1.0


@pytest.mark.parametrize(
    "url",
    ["https://www.paypal.com/", "https://amazon.com/", "https://github.com/", "https://python.org/"],
)
def test_legit_domains_are_not_typosquats(url):
    assert extract_features(url)["typosquat"] == 0.0


def test_brand_impersonation_in_subdomain():
    f = extract_features("http://paypal.com.account-verify.top/login")
    assert f["brand_impersonation"] == 1.0
    assert f["suspicious_tld"] == 1.0


def test_brand_on_own_domain_is_fine():
    assert extract_features("https://www.paypal.com/paypal/help")["brand_impersonation"] == 0.0


@pytest.mark.parametrize("url", ["https://first-purchase.com/", "https://pineapple.com/", "https://steamboat.org/"])
def test_short_brand_names_need_word_boundaries(url):
    assert extract_features(url)["brand_impersonation"] == 0.0


def test_userinfo_trick_flagged_but_medium_handles_are_not():
    assert extract_features("http://paypal.com@evil.example/")["has_at_symbol"] == 1.0
    assert extract_features("https://medium.com/@alice/post")["has_at_symbol"] == 0.0


def test_punycode_and_unicode_hosts():
    assert extract_features("http://xn--pypal-4ve.com/")["has_punycode"] == 1.0
    assert extract_features("http://pаypal.com/")["has_punycode"] == 1.0  # Cyrillic 'а'


def test_misc_flags():
    f = extract_features("http://1.2.3.4:8080/a//b/update.exe")
    assert f["has_ip_host"] == 1.0
    assert f["nonstandard_port"] == 1.0
    assert f["has_double_slash_path"] == 1.0
    assert f["sensitive_extension"] == 1.0
    assert f["uses_https"] == 0.0
    assert extract_features("https://bit.ly/abc")["is_shortener"] == 1.0
    assert extract_features("https://x.netlify.app/")["is_free_hosting"] == 1.0
