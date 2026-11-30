"""
url_features.py — Member 2: URL extraction and heuristic scoring.

No network calls. Everything works offline.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "online", "site", "icu", "cfd", "buzz",
    "tk", "ml", "ga", "cf", "gq", "work", "rest", "live", "support",
    "loan", "country", "zip", "mov",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
    "rb.gy", "ow.ly", "shorturl.at", "tiny.cc", "rebrand.ly", "bl.ink",
    "t.ly",
}

SUSPICIOUS_URL_WORDS = {
    "login", "verify", "update", "secure", "account", "kyc", "bank",
    "refund", "claim", "reward", "free", "bonus", "upi", "otp",
    "wallet", "confirm",
}

# Regex to find URLs in free text
_RE_URL = re.compile(
    r"https?://[^\s<>\"'()]+|"            # http(s):// URLs
    r"www\.[a-zA-Z0-9.-]+(?:/[^\s<>\"'()]*)?|"  # www. URLs
    r"(?<!\w)(?:[a-zA-Z0-9-]+\.)"
    r"(?:com|org|net|in|xyz|top|click|online|cfd|site|icu|live|support"
    r"|gov|co\.in|edu|io|app|store|shop|club|biz|info|mobi|tv|name"
    r"|buzz|tk|ml|ga|cf|gq|work|rest|loan|country|zip|mov)"
    r"(?:/[^\s<>\"'()]*)?",
    re.IGNORECASE,
)

# Trailing punctuation to strip
_RE_TRAILING = re.compile(r"[.,;:!?)>\]'\"]+$")

# IPv4 in host (decimal or hex)
_RE_IPV4 = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}$"
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def extract_urls(text: str) -> list[str]:
    """
    Extract all URLs from free text.

    Parameters
    ----------
    text : str
        Raw message text.

    Returns
    -------
    list[str]
        De-duplicated list of URLs in order of appearance.
    """
    matches = _RE_URL.findall(str(text))
    seen: set[str] = set()
    result: list[str] = []
    for m in matches:
        m = _RE_TRAILING.sub("", m)
        if m and m not in seen:
            seen.add(m)
            result.append(m)
    return result


def extract_url_features(url: str) -> dict:
    """
    Compute heuristic features for a single URL.

    Parameters
    ----------
    url : str
        A URL string (scheme is optional; http:// prepended if missing).

    Returns
    -------
    dict
        Feature dictionary with exactly the keys described in the spec.
    """
    raw = str(url).strip()
    # Normalise — add scheme if missing
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        normalised = "http://" + raw
        https = False
    else:
        normalised = raw
        https = raw.lower().startswith("https://")

    parsed = urlparse(normalised)
    host = parsed.netloc.lower()

    # Remove port from host
    if ":" in host:
        host = host.rsplit(":", 1)[0]

    # Remove userinfo (user:pass@)
    if "@" in host:
        host = host.split("@", 1)[1]

    # TLD
    host_parts = [p for p in host.split(".") if p]
    tld = host_parts[-1] if host_parts else ""

    # IP address detection
    is_ip = False
    try:
        ipaddress.IPv4Address(host)
        is_ip = True
    except ValueError:
        pass
    if not is_ip:
        # Hex/decimal-encoded IP heuristic: host is all digits / hex separated by dots
        if _RE_IPV4.match(host):
            is_ip = True

    num_subdomains = max(0, len(host_parts) - 2)
    num_dots = host.count(".")
    num_hyphens = host.count("-")

    # Digits in host (excluding pure IP)
    has_digits_in_host = bool(re.search(r"\d", host)) and not is_ip

    path = parsed.path or ""
    has_suspicious_keywords = bool(
        SUSPICIOUS_URL_WORDS & (set(re.findall(r"[a-z]+", host + path.lower())))
    )

    return {
        "url": normalised,
        "url_length": len(raw),
        "has_at_symbol": "@" in raw,
        "has_ip_address": is_ip,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_subdomains": num_subdomains,
        "uses_https": https,
        "tld": tld,
        "has_suspicious_tld": tld in SUSPICIOUS_TLDS,
        "is_shortener": host in URL_SHORTENERS,
        "has_digits_in_host": has_digits_in_host,
        "path_length": len(path),
        "has_suspicious_keywords": has_suspicious_keywords,
    }


def score_url(features: dict) -> tuple[float, list[str]]:
    """
    Score a URL for phishing risk using additive weights.

    Parameters
    ----------
    features : dict
        Output of extract_url_features().

    Returns
    -------
    tuple[float, list[str]]
        (score 0.0–1.0, list of human-readable warning strings)
    """
    score = 0.0
    warnings: list[str] = []

    if features.get("has_ip_address"):
        score += 0.35
        warnings.append("URL uses an IP address instead of a domain name")

    if features.get("has_at_symbol"):
        score += 0.25
        warnings.append("URL contains '@', which can hide the real destination")

    if features.get("is_shortener"):
        score += 0.20
        warnings.append("URL is shortened, so the real destination is hidden")

    if features.get("has_suspicious_tld"):
        tld = features.get("tld", "")
        score += 0.20
        warnings.append(f"URL uses a suspicious domain extension (.{tld})")

    if not features.get("uses_https"):
        score += 0.15
        warnings.append("URL does not use HTTPS")

    if features.get("url_length", 0) > 75:
        score += 0.15
        warnings.append("URL is unusually long")

    if features.get("num_dots", 0) >= 4 or features.get("num_subdomains", 0) >= 3:
        score += 0.10
        warnings.append("URL has many subdomains")

    if features.get("num_hyphens", 0) >= 2:
        score += 0.10
        warnings.append("URL domain contains multiple hyphens")

    if features.get("has_suspicious_keywords"):
        score += 0.15
        warnings.append("URL contains words commonly used in scams (login/verify/kyc…)")

    if features.get("has_digits_in_host"):
        score += 0.05
        warnings.append("URL domain mixes digits into the name")

    return min(1.0, score), warnings

