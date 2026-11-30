"""
indicators.py — Member 2: rule-based text analysis for phishing signals.

Operates on the RAW message (not the preprocessed text).
No circular imports: this module MAY import from url_features.py.
"""

from __future__ import annotations

import re

from url_features import extract_urls, extract_url_features, URL_SHORTENERS, SUSPICIOUS_TLDS


# ---------------------------------------------------------------------------
# Category definitions
# ---------------------------------------------------------------------------

# 1. Urgency / pressure  (weight 0.25)
_URGENCY_PATTERNS = [
    r"\bimmediately\b", r"\burgent(?:ly)?\b", r"\blast chance\b",
    r"\bact now\b", r"\bright now\b", r"\bwithin 24 hours?\b",
    r"\bwithin \d+ hours?\b", r"\bexpires? today\b", r"\bfinal notice\b",
    r"\bfinal warning\b", r"\btoday only\b", r"\bhurry\b",
    r"\blimited time\b", r"\bdon'?t delay\b",
    r"\bwill be blocked\b", r"\bwill be suspended\b",
    r"\bwill be disconnected\b", r"\bwill be deactivated\b",
    r"\baccount will be closed\b", r"\babhi\b", r"\bturant\b", r"\bjaldi\b",
]

# 2. Sensitive info request  (weight 0.40)
# Match verb + target, excluding negations
_SENSITIVE_TARGETS = (
    r"(?:otp|pin|upi\s*pin|mpin|password|cvv|card\s*number|expiry|"
    r"aadhaar|aadhar|pan|net[\s-]?banking|netbanking|account\s*number|"
    r"card\s*details?|banking\s*credentials?|card\s*cvv|debit\s*card|"
    r"credit\s*card)"
)
_SENSITIVE_VERBS = r"(?:share|send|enter|provide|confirm|verify|submit|tell|give|update)"
_NEGATIONS = r"(?:do\s+not|don'?t|never|not\s+to|please\s+do\s+not|never\s+share)"

# 3. Prize / lottery / reward  (weight 0.30)
_PRIZE_PATTERNS = [
    r"\byou\s*(?:have\s*)?won\b", r"\byou'?ve\s*won\b", r"\bwinner\b",
    r"\bcongratulations\b", r"\blottery\b", r"\blucky\s*draw\b",
    r"\bkbc\b", r"\bprize\b", r"\bjackpot\b", r"\bfree\s*gift\b",
    r"\breward\s*points\b", r"\bcashback\b", r"\bclaim\s*your\b",
    r"\bclaim\s*now\b", r"\bselected\s*for\b", r"\bgift\s*voucher\b",
    r"\bbonus\b",
]

# 4. Suspicious links — handled programmatically via url_features

# 5. Financial threat / impersonation  (weight 0.15)
_FINANCIAL_PATTERNS = [
    r"\baccount\s*blocked\b", r"\baccount\s*suspended\b",
    r"\bkyc\b", r"\bkyc\s*update\b", r"\bkyc\s*expired\b",
    r"\bpan\s*not\s*linked\b", r"\baadhaar\s*not\s*linked\b",
    r"\baadhar\s*not\s*linked\b", r"\bcard\s*blocked\b",
    r"\brefund\s*pending\b", r"\bincome\s*tax\b", r"\bcustoms\b",
    r"\bparcel\s*held\b", r"\belectricity\s*disconnected\b",
    r"\bsim\s*deactivated\b", r"\bbank\s*officer\b",
    r"\brbi\b", r"\bdepartment\b",
]

# 6. Money request  (weight 0.20)
_MONEY_REQUEST_PATTERNS = [
    r"\b(?:pay|transfer|send)\b.{0,40}(?:rs|inr|₹|rupees?|fee|amount)",
    r"\bregistration\s*fee\b", r"\bprocessing\s*fee\b",
    r"\bcustoms\s*fee\b", r"\bredelivery\s*fee\b",
    r"\btoken\s*amount\b",
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SENSITIVE_RE = re.compile(
    rf"(?:^|[^a-z])({_SENSITIVE_VERBS})\W+(?:\w+\W+){{0,4}}({_SENSITIVE_TARGETS})",
    re.IGNORECASE,
)
_NEGATION_RE = re.compile(
    rf"{_NEGATIONS}\b.{{0,30}}({_SENSITIVE_VERBS})",
    re.IGNORECASE,
)


def _find_patterns(text: str, patterns: list[str]) -> list[str]:
    """Return all matched phrases from the pattern list."""
    matched: list[str] = []
    for pat in patterns:
        for m in re.finditer(pat, text, re.IGNORECASE):
            phrase = m.group(0).strip()
            if phrase not in matched:
                matched.append(phrase)
    return matched


def _check_sensitive_info(text: str) -> list[str]:
    """
    Detect requests for sensitive information, excluding negated forms.

    Returns list of matched phrases.
    """
    # Find negation positions (positions where the verb is preceded by a negation)
    negated_positions: set[int] = set()
    for m in _NEGATION_RE.finditer(text):
        negated_positions.add(m.start())

    matches: list[str] = []
    for m in _SENSITIVE_RE.finditer(text):
        # Check if this match is in a negation zone
        in_negated = any(
            abs(m.start() - neg_pos) < 60 for neg_pos in negated_positions
        )
        if not in_negated:
            phrase = m.group(0).strip()
            if phrase not in matches:
                matches.append(phrase)
    return matches


def _check_suspicious_links(text: str) -> list[str]:
    """Check for suspicious links in the message."""
    warnings: list[str] = []
    urls = extract_urls(text)

    for url in urls:
        try:
            feat = extract_url_features(url)
            tld = feat.get("tld", "")
            if feat.get("is_shortener") or feat.get("has_suspicious_tld") or feat.get("has_ip_address"):
                warnings.append(url)
        except Exception:
            pass

    # Phrase-based triggers
    phrase_patterns = [
        r"\bclick\s*here\b", r"\bclick\s*the\s*link\b", r"\btap\s*the\s*link\b",
        r"\bclick\s*below\b", r"\blogin\s*here\b", r"\bverify\s*here\b",
        r"\bvisit\s*link\b",
    ]
    for pat in phrase_patterns:
        for m in re.finditer(pat, text, re.IGNORECASE):
            phrase = m.group(0).strip()
            if phrase not in warnings:
                warnings.append(phrase)

    return warnings


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_text(message: str) -> dict:
    """
    Analyse a raw message for phishing indicators.

    Parameters
    ----------
    message : str
        Raw (unprocessed) message text.

    Returns
    -------
    dict
        {
            "score": float (0.0–1.0),
            "warnings": list[str],
            "matched": dict[str, list[str]]
        }
    """
    text = str(message)
    total_score = 0.0
    warnings: list[str] = []
    matched: dict[str, list[str]] = {}

    # 1. Urgency
    urgency_matches = _find_patterns(text, _URGENCY_PATTERNS)
    if urgency_matches:
        total_score += 0.25
        sample = '", "'.join(urgency_matches[:3])
        warnings.append(f'Urgency language detected: "{sample}"')
        matched["urgency"] = urgency_matches

    # 2. Sensitive info request
    sensitive_matches = _check_sensitive_info(text)
    if sensitive_matches:
        total_score += 0.40
        warnings.append("Asks for sensitive information (OTP / PIN / password / card details)")
        matched["sensitive_info"] = sensitive_matches

    # 3. Prize / lottery
    prize_matches = _find_patterns(text, _PRIZE_PATTERNS)
    if prize_matches:
        total_score += 0.30
        sample = '", "'.join(prize_matches[:3])
        warnings.append(f'Prize or lottery wording detected: "{sample}"')
        matched["prize"] = prize_matches

    # 4. Suspicious links
    link_matches = _check_suspicious_links(text)
    if link_matches:
        total_score += 0.20
        warnings.append("Contains a suspicious link")
        matched["suspicious_links"] = link_matches

    # 5. Financial threat / impersonation
    financial_matches = _find_patterns(text, _FINANCIAL_PATTERNS)
    if financial_matches:
        total_score += 0.15
        sample = '", "'.join(financial_matches[:3])
        warnings.append(f'Financial threat or impersonation detected: "{sample}"')
        matched["financial_threat"] = financial_matches

    # 6. Money request
    money_matches = _find_patterns(text, _MONEY_REQUEST_PATTERNS)
    if money_matches:
        total_score += 0.20
        warnings.append("Message requests payment or financial action")
        matched["money_request"] = money_matches

    return {
        "score": round(min(1.0, total_score), 4),
        "warnings": warnings,
        "matched": matched,
    }

