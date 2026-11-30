"""
tests/test_url_features.py — Unit tests for url_features.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from url_features import extract_urls, extract_url_features, score_url


class TestExtractUrls:
    def test_http_url(self):
        urls = extract_urls("Visit http://example.com for details")
        assert "http://example.com" in urls

    def test_https_url(self):
        urls = extract_urls("Go to https://www.amazon.in/orders")
        assert any("amazon.in" in u for u in urls)

    def test_shortener(self):
        urls = extract_urls("Click http://bit.ly/3xAbc")
        assert any("bit.ly" in u for u in urls)

    def test_no_url(self):
        urls = extract_urls("No URL in this message at all")
        assert urls == []

    def test_trailing_punctuation_stripped(self):
        urls = extract_urls("See http://example.com.")
        for u in urls:
            assert not u.endswith(".")

    def test_deduplication(self):
        urls = extract_urls("http://bit.ly/abc and again http://bit.ly/abc")
        assert len([u for u in urls if "bit.ly/abc" in u]) == 1


class TestExtractUrlFeatures:
    def test_https_flag(self):
        feat = extract_url_features("https://google.com")
        assert feat["uses_https"] is True

    def test_http_flag(self):
        feat = extract_url_features("http://google.com")
        assert feat["uses_https"] is False

    def test_missing_scheme(self):
        feat = extract_url_features("example.com/page")
        assert feat["uses_https"] is False

    def test_ip_address(self):
        feat = extract_url_features("http://192.168.1.5/verify")
        assert feat["has_ip_address"] is True

    def test_at_symbol(self):
        feat = extract_url_features("http://user@evil.com/page")
        assert feat["has_at_symbol"] is True

    def test_suspicious_tld(self):
        feat = extract_url_features("http://sbi-kyc.xyz/login")
        assert feat["has_suspicious_tld"] is True
        assert feat["tld"] == "xyz"

    def test_shortener(self):
        feat = extract_url_features("http://bit.ly/3xAbc")
        assert feat["is_shortener"] is True

    def test_suspicious_keywords(self):
        feat = extract_url_features("http://hdfc-secure-login.com/verify")
        assert feat["has_suspicious_keywords"] is True

    def test_url_length(self):
        long_url = "http://example.com/" + "a" * 100
        feat = extract_url_features(long_url)
        assert feat["url_length"] > 75


class TestScoreUrl:
    def test_ip_address_high_score(self):
        feat = extract_url_features("http://192.168.1.5/verify")
        score, warnings = score_url(feat)
        assert score >= 0.35
        assert any("IP address" in w for w in warnings)

    def test_shortener_warning(self):
        feat = extract_url_features("http://bit.ly/3xAbc")
        score, warnings = score_url(feat)
        assert any("shortened" in w.lower() for w in warnings)

    def test_suspicious_tld_warning(self):
        feat = extract_url_features("http://kyc-update.xyz")
        score, warnings = score_url(feat)
        assert any(".xyz" in w for w in warnings)

    def test_legit_url_low_score(self):
        feat = extract_url_features("https://www.amazon.in/orders")
        score, _ = score_url(feat)
        assert score < 0.3

    def test_score_capped_at_one(self):
        feat = {
            "has_ip_address": True, "has_at_symbol": True, "is_shortener": True,
            "has_suspicious_tld": True, "uses_https": False, "url_length": 200,
            "num_dots": 5, "num_subdomains": 4, "num_hyphens": 3,
            "has_suspicious_keywords": True, "has_digits_in_host": True, "tld": "xyz",
        }
        score, _ = score_url(feat)
        assert score <= 1.0

