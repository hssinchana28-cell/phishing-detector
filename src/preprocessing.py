"""
src/preprocessing.py — shared text preprocessing for training and inference.

Member 1 owns this file. Both train_model.py and detector.py must import
clean_text from here — never duplicate the logic.
"""

from __future__ import annotations

import re
import string
from typing import List


# ---------------------------------------------------------------------------
# Stopword list (falls back to built-in if NLTK is unavailable)
# ---------------------------------------------------------------------------

_KEEP_WORDS = {"not", "no", "now", "your", "you", "immediately", "urgent"}

_FALLBACK_STOPWORDS = {
    "i", "me", "my", "myself", "we", "our", "ours", "ourselves", "he",
    "him", "his", "himself", "she", "her", "hers", "herself", "it", "its",
    "itself", "they", "them", "their", "theirs", "themselves", "what",
    "which", "who", "whom", "this", "that", "these", "those", "am", "is",
    "are", "was", "were", "be", "been", "being", "have", "has", "had",
    "having", "do", "does", "did", "doing", "a", "an", "the", "and",
    "but", "if", "or", "because", "as", "until", "while", "of", "at",
    "by", "for", "with", "about", "against", "between", "into", "through",
    "during", "before", "after", "above", "below", "to", "from", "up",
    "down", "in", "out", "on", "off", "over", "under", "again", "further",
    "then", "once", "here", "there", "when", "where", "why", "how", "all",
    "both", "each", "few", "more", "most", "other", "some", "such", "only",
    "own", "same", "so", "than", "too", "very", "s", "t", "can", "will",
    "just", "don", "should", "would", "could", "has", "ll", "re", "ve",
    "d", "m",
} - _KEEP_WORDS


def _get_stopwords() -> set:
    """Return the NLTK English stopword set minus the words we always keep."""
    try:
        from nltk.corpus import stopwords
        sw = set(stopwords.words("english"))
        return sw - _KEEP_WORDS
    except Exception:
        return _FALLBACK_STOPWORDS


def _tokenize(text: str) -> List[str]:
    """Tokenise using NLTK word_tokenize, falling back to str.split."""
    try:
        import nltk
        return nltk.word_tokenize(text)
    except Exception:
        return text.split()


# ---------------------------------------------------------------------------
# Regexes (compiled once)
# ---------------------------------------------------------------------------

_RE_URL = re.compile(
    r"https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9.-]+\.(com|org|net|in|xyz|top|click|online|cfd|gov|co)\S*",
    re.IGNORECASE,
)
_RE_EMAIL = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_RE_PHONE_IN = re.compile(
    r"(?:\+91[-\s]?)?(?:[6-9]\d{9}|(?:[2-9]\d{7,8}))"
)
_RE_MONEY = re.compile(
    r"(?:rs\.?|₹|inr)\s?[\d,]+(?:\.\d+)?|[\d,]+(?:\.\d+)?\s?(?:rs\.?|₹|inr)",
    re.IGNORECASE,
)
_RE_DIGITS = re.compile(r"\b\d[\d,.]*\b")
_RE_NON_ALPHA = re.compile(r"[^a-z\s]")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def clean_text(text: str) -> str:
    """
    Normalise a raw message for TF-IDF vectorisation.

    Steps (applied in order):
    1. Cast to str, lowercase.
    2. Replace URLs → 'urltoken', emails → 'emailtoken',
       Indian phone numbers → 'phonetoken', currency amounts → 'moneytoken',
       remaining digit runs → 'numtoken'.
    3. Remove all non-alphabetic, non-space characters.
    4. Tokenise (NLTK word_tokenize or str.split fallback).
    5. Remove English stopwords, keeping phishing-signal words.
    6. Light stemming (PorterStemmer, skipped if unavailable).
    7. Re-join with single spaces.

    Parameters
    ----------
    text : str
        Raw message text.

    Returns
    -------
    str
        Cleaned, normalised text suitable for TF-IDF.
    """
    text = str(text).lower()

    # Step 2 — replace meaningful patterns with tokens
    text = _RE_URL.sub(" urltoken ", text)
    text = _RE_EMAIL.sub(" emailtoken ", text)
    text = _RE_PHONE_IN.sub(" phonetoken ", text)
    text = _RE_MONEY.sub(" moneytoken ", text)
    text = _RE_DIGITS.sub(" numtoken ", text)

    # Step 3 — strip non-alpha chars
    text = _RE_NON_ALPHA.sub(" ", text)

    # Step 4 — tokenise
    tokens = _tokenize(text)

    # Step 5 — remove stopwords
    stopwords = _get_stopwords()
    tokens = [t for t in tokens if t not in stopwords and len(t) > 1]

    # Step 6 — stem (optional, with graceful fallback)
    try:
        from nltk.stem import PorterStemmer
        stemmer = PorterStemmer()
        tokens = [stemmer.stem(t) for t in tokens]
    except Exception:
        pass

    # Step 7 — rejoin
    return " ".join(tokens)

