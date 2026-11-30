"""
detector.py — Member 2: main prediction pipeline combining ML + rules + URL signals.

Usage:
    python detector.py "message text here" --url "http://example.com"
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.WARNING,
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
MAX_MESSAGE_LENGTH = 5000
MAX_URL_LENGTH = 2048
ROOT = Path(__file__).parent

# ---------------------------------------------------------------------------
# Lazy model loading (cached at module level)
# ---------------------------------------------------------------------------
_model = None
_vectorizer = None
_model_load_error: Optional[str] = None


def _load_model():
    """Load the ML model and vectorizer once; cache at module level."""
    global _model, _vectorizer, _model_load_error
    if _model is not None or _model_load_error is not None:
        return

    import joblib

    model_path = ROOT / "models" / "model.pkl"
    vec_path = ROOT / "models" / "vectorizer.pkl"

    try:
        _model = joblib.load(model_path)
        _vectorizer = joblib.load(vec_path)
        logger.info("ML model loaded successfully")
    except FileNotFoundError as e:
        _model_load_error = "ML model unavailable — result based on rules only"
        logger.warning("Model files not found: %s", e)
    except Exception as e:
        _model_load_error = "ML model unavailable — result based on rules only"
        logger.error("Failed to load model: %s", e)


# ---------------------------------------------------------------------------
# Error result helper
# ---------------------------------------------------------------------------

def _error_result(message: str) -> dict:
    return {
        "label": "Unknown",
        "confidence": 0.0,
        "phishing_score": 0.0,
        "risk_level": "Low",
        "warnings": [],
        "details": {
            "ml_probability": None,
            "rule_score": 0.0,
            "url_score": None,
            "url_features": None,
            "extracted_urls": [],
        },
        "error": message,
    }


# ---------------------------------------------------------------------------
# Main predict function
# ---------------------------------------------------------------------------

def predict(message: str, url: Optional[str] = None) -> dict:
    """
    Analyse a message (and optional URL) for phishing.

    Parameters
    ----------
    message : str
        Raw message text (SMS, WhatsApp, email body).
    url : str | None
        Optional explicit URL to also analyse.

    Returns
    -------
    dict
        Result dictionary with keys: label, confidence, phishing_score,
        risk_level, warnings, details, error.
    """
    try:
        # ------------------------------------------------------------------
        # Input validation
        # ------------------------------------------------------------------
        if not isinstance(message, str):
            return _error_result("Message must be text")

        message = message.strip()
        if not message:
            return _error_result("Message is empty")

        if len(message) > MAX_MESSAGE_LENGTH:
            return _error_result(f"Message too long (max {MAX_MESSAGE_LENGTH} characters)")

        if url is not None:
            if not isinstance(url, str):
                return _error_result("URL must be text")
            url = url.strip() or None

        if url and len(url) > MAX_URL_LENGTH:
            return _error_result(f"URL too long (max {MAX_URL_LENGTH} characters)")

        # ------------------------------------------------------------------
        # ML signal
        # ------------------------------------------------------------------
        _load_model()
        ml_probability: Optional[float] = None
        ml_warning: Optional[str] = None

        if _model is not None and _vectorizer is not None:
            try:
                from src.preprocessing import clean_text
                cleaned = clean_text(message)
                X = _vectorizer.transform([cleaned])
                proba = _model.predict_proba(X)[0]
                ml_probability = round(float(proba[1]), 4)
            except Exception as e:
                logger.error("ML inference failed: %s", e)
                ml_warning = "ML model unavailable — result based on rules only"
        else:
            ml_warning = _model_load_error or "ML model unavailable — result based on rules only"

        # ------------------------------------------------------------------
        # Rule-based signal
        # ------------------------------------------------------------------
        from indicators import analyze_text
        rule_result = analyze_text(message)
        rule_score: float = rule_result["score"]
        rule_warnings: list[str] = rule_result["warnings"]
        rule_matched: dict = rule_result["matched"]

        # ------------------------------------------------------------------
        # URL signal
        # ------------------------------------------------------------------
        from url_features import extract_urls, extract_url_features, score_url

        extracted_urls = extract_urls(message)
        all_urls = list(dict.fromkeys(extracted_urls + ([url] if url else [])))

        url_score: Optional[float] = None
        url_warnings: list[str] = []
        all_url_features: Optional[dict] = None

        if all_urls:
            best_score = 0.0
            best_features = None
            for u in all_urls:
                try:
                    feat = extract_url_features(u)
                    s, w = score_url(feat)
                    if s > best_score:
                        best_score = s
                        best_features = feat
                    for warning in w:
                        if warning not in url_warnings:
                            url_warnings.append(warning)
                except Exception as e:
                    logger.warning("URL analysis failed (%s)", type(e).__name__)
            url_score = round(best_score, 4)
            all_url_features = best_features

        # ------------------------------------------------------------------
        # Combine signals
        # ------------------------------------------------------------------
        urgency_detected = "urgency" in rule_matched
        sensitive_info_detected = "sensitive_info" in rule_matched

        if ml_probability is not None:
            if url_score is None:
                phishing_score = 0.70 * ml_probability + 0.30 * rule_score
            else:
                phishing_score = 0.55 * ml_probability + 0.25 * rule_score + 0.20 * url_score
        else:
            # Renormalise without ML
            if url_score is None:
                phishing_score = rule_score
            else:
                # rule weight 0.25→0.556, url weight 0.20→0.444
                phishing_score = (0.25 / 0.45) * rule_score + (0.20 / 0.45) * url_score

        # Overrides
        if sensitive_info_detected and (
            (url_score is not None and url_score >= 0.4) or urgency_detected
        ):
            phishing_score = max(phishing_score, 0.85)

        if url_score is not None and url_score >= 0.7:
            phishing_score = max(phishing_score, 0.75)

        if not rule_matched and url_score is None and ml_probability is not None and ml_probability < 0.2:
            phishing_score = min(phishing_score, ml_probability)

        phishing_score = round(min(1.0, max(0.0, phishing_score)), 4)

        # Label
        label = "Phishing" if phishing_score >= 0.5 else "Legitimate"
        confidence = round(phishing_score if label == "Phishing" else 1.0 - phishing_score, 4)

        # Risk level
        if phishing_score >= 0.75:
            risk_level = "High"
        elif phishing_score >= 0.35:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        # ------------------------------------------------------------------
        # Aggregate warnings (ordered, deduplicated)
        # ------------------------------------------------------------------
        final_warnings: list[str] = []
        ordered_sources = [
            [w for w in rule_warnings if "sensitive information" in w.lower()],
            [w for w in rule_warnings if "urgency" in w.lower()],
            [w for w in rule_warnings if "prize" in w.lower() or "lottery" in w.lower()],
            [w for w in rule_warnings if "payment" in w.lower() or "financial" in w.lower()],
            [w for w in rule_warnings if "suspicious link" in w.lower()],
            url_warnings,
            rule_warnings,
        ]
        for group in ordered_sources:
            for w in group:
                if w not in final_warnings:
                    final_warnings.append(w)

        if ml_warning:
            final_warnings.append(ml_warning)

        return {
            "label": label,
            "confidence": confidence,
            "phishing_score": phishing_score,
            "risk_level": risk_level,
            "warnings": final_warnings,
            "details": {
                "ml_probability": ml_probability,
                "rule_score": rule_score,
                "url_score": url_score,
                "url_features": all_url_features,
                "extracted_urls": extracted_urls,
            },
            "error": None,
        }

    except Exception as e:
        logger.error("Unexpected error in predict(): %s", e, exc_info=True)
        return _error_result(f"Unexpected error: {str(e)}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Phishing & Scam Message Detector CLI")
    parser.add_argument("message", nargs="?", help="Message text to analyse")
    parser.add_argument("--url", default=None, help="Optional URL to also analyse")
    args = parser.parse_args()

    if not args.message:
        parser.print_help()
        sys.exit(1)

    result = predict(args.message, args.url)
    print(json.dumps(result, indent=2))

