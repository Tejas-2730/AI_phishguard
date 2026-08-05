"""PhishGuard Phase 2 — advanced URL feature extraction tests."""

from __future__ import annotations

from app.features.extractors.url_extractor import URLFeatureExtractor

ext = URLFeatureExtractor()


def _feats(url: str) -> dict:
    return ext.extract(url).model_dump()


# ── Phase 1 features remain intact ─────────────────────────────────────────

def test_legacy_features_present():
    f = _feats("https://www.example.com/path?id=1")
    for key in (
        "url_length", "hostname_length", "dot_count", "hyphen_count",
        "has_https", "has_ip_address", "subdomain_count", "path_depth",
        "url_entropy", "digit_ratio",
    ):
        assert key in f, f"missing legacy feature {key}"
    assert f["has_https"] == 1
    assert f["url_length"] > 0


def test_entropy_of_random_dga_domain_exceeds_legit():
    legit = _feats("https://www.google.com/search")["url_entropy"]
    dga = _feats("http://xvqz8k2m4r9b7n3p1.ru/payload")["url_entropy"]
    assert dga > legit


# ── Phase 2 advanced features ─────────────────────────────────────────────

def test_domain_entropy():
    f = _feats("https://login.paypal.com/secure")
    assert f["domain_entropy"] is not None
    assert 0 <= f["domain_entropy"] <= 8


def test_suspicious_keyword_count():
    f = _feats("https://paypal.com.secure-verify-login.example.net/account/update")
    assert f["suspicious_keyword_count"] >= 3
    clean = _feats("https://www.openai.com/research")
    assert clean["suspicious_keyword_count"] == 0


def test_tld_risk():
    risky = _feats("http://free-gift-bonus.xyz/claim")
    assert risky["tld_risk_score"] == 1.0
    safe = _feats("https://www.example.com/")
    assert safe["tld_risk_score"] == 0.0


def test_unicode_and_punycode_detection():
    # Cyrillic lookalike hostname
    f = _feats("https://раураl.com/login")  # 'p' replaced with Cyrillic 'р'
    assert f["has_unicode"] == 1
    assert f["homograph_risk"] == 1
    # Explicit punycode
    f2 = _feats("https://xn--80ak6aa92e.com/")
    assert f2["has_punycode"] == 1


def test_special_char_ratio():
    f = _feats("https://example.com/a;b?c=1&d=2")
    assert 0 < f["special_char_ratio"] <= 1


def test_brand_similarity_detects_typosquat():
    # paypa1 → paypal: edit distance 1
    f = _feats("https://www.paypa1-secure.com/login")
    assert f["brand_similarity_max"] > 0.7
    assert f["brand_edit_distance_min"] <= 2
    # brand token present in hostname
    g = _feats("https://paypal.verify-login.example.com/")
    assert g["brand_in_hostname"] == 1
    # unrelated domain scores low (no brand within 2 edits)
    h = _feats("https://www.openweatherdata.info/")
    assert h["brand_similarity_max"] < 0.5
    assert h["brand_edit_distance_min"] > 2


def test_https_in_hostname_deception():
    f = _feats("https://www.example.com.https-verify.com/")
    assert f["https_in_hostname"] == 1


def test_phishing_url_accumulates_risk_signals():
    """A canonical phishing URL triggers multiple advanced signals at once."""
    f = _feats("http://paypal-secure-login2.xyz/login?cmd=1234&user=admin@evil.com")
    assert f["suspicious_keyword_count"] >= 2  # login + secure
    assert f["tld_risk_score"] == 1.0
    assert f["brand_in_hostname"] == 1
    assert f["at_symbol_count"] >= 1
    assert f["digit_ratio"] > 0
    assert f["homograph_risk"] in (0, 1)
