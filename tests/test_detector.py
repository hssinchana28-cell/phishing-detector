"""
tests/test_detector.py — Unit tests for detector.py predict() function.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from detector import predict


class TestInputValidation:
    def test_non_string_message_returns_error(self):
        result = predict(123)
        assert result["label"] == "Unknown"
        assert result["error"] is not None
        assert result["confidence"] == 0.0

    def test_none_message_returns_error(self):
        result = predict(None)
        assert result["label"] == "Unknown"
        assert result["error"] is not None

    def test_empty_message_returns_error(self):
        result = predict("")
        assert result["label"] == "Unknown"
        assert result["error"] is not None

    def test_whitespace_only_returns_error(self):
        result = predict("   \n\t  ")
        assert result["label"] == "Unknown"
        assert result["error"] is not None

    def test_too_long_message_returns_error(self):
        result = predict("a" * 5001)
        assert result["label"] == "Unknown"
        assert "too long" in (result["error"] or "").lower()

    def test_non_string_url_returns_error(self):
        result = predict("Valid message", url=12345)
        assert result["label"] == "Unknown"
        assert result["error"] is not None


class TestResultStructure:
    def test_result_has_all_keys(self):
        result = predict("Hello")
        assert "label" in result
        assert "confidence" in result
        assert "phishing_score" in result
        assert "risk_level" in result
        assert "warnings" in result
        assert "details" in result
        assert "error" in result

    def test_details_has_all_keys(self):
        result = predict("Hello")
        details = result["details"]
        assert "ml_probability" in details
        assert "rule_score" in details
        assert "url_score" in details
        assert "url_features" in details
        assert "extracted_urls" in details

    def test_confidence_between_zero_and_one(self):
        for msg in ["Hello", "URGENT! Share your OTP now!", "You won the lottery!"]:
            result = predict(msg)
            assert 0.0 <= result["confidence"] <= 1.0

    def test_phishing_score_between_zero_and_one(self):
        result = predict("URGENT: Your account will be blocked. Share OTP: http://192.168.1.5")
        assert 0.0 <= result["phishing_score"] <= 1.0

    def test_label_valid_values(self):
        for msg in ["Hello", "URGENT! Share OTP", "You won a prize!"]:
            result = predict(msg)
            assert result["label"] in {"Phishing", "Legitimate", "Unknown"}

    def test_risk_level_valid_values(self):
        result = predict("Hello")
        assert result["risk_level"] in {"Low", "Medium", "High"}


class TestQualityBar:
    """Key detection quality tests per Section 9 of the spec."""

    def test_legit_otp_no_sensitive_warning(self):
        """'Do not share OTP' should be Legitimate with no sensitive-info warning."""
        result = predict("Your OTP is 482913. Do not share this OTP with anyone. -HDFC Bank")
        assert result["label"] == "Legitimate"
        warnings_text = " ".join(result["warnings"]).lower()
        assert "sensitive information" not in warnings_text

    def test_otp_request_phishing(self):
        """Explicit OTP request + urgency + IP URL must be Phishing."""
        result = predict(
            "Share your OTP immediately or your account will be blocked: http://192.168.1.5/verify"
        )
        assert result["label"] == "Phishing"

    def test_kyc_scam_phishing(self):
        """KYC scam with suspicious TLD must be Phishing."""
        result = predict("Update KYC now: http://sbi-kyc.xyz")
        assert result["label"] == "Phishing"

    def test_short_chat_legitimate(self):
        """Very simple chat message should be Legitimate."""
        result = predict("Lunch at 1?")
        assert result["label"] == "Legitimate"
        assert result["confidence"] > 0.6

    def test_lottery_phishing(self):
        """Prize/lottery message with shortener should be Phishing."""
        result = predict("You won a lottery! Click http://bit.ly/abc to claim")
        assert result["label"] == "Phishing"
        warnings_text = " ".join(result["warnings"]).lower()
        assert any(
            kw in warnings_text for kw in ["lottery", "prize", "shortened"]
        )

    def test_bank_debit_alert_legitimate(self):
        """Real bank debit alert should be Legitimate."""
        result = predict("Rs 500 debited from A/c XX12 via UPI. -SBI")
        assert result["label"] == "Legitimate"


class TestEdgeCases:
    def test_url_in_message_extracted(self):
        result = predict("Visit http://bit.ly/3xAbc for prize")
        assert result["details"]["extracted_urls"] != [] or result["details"]["url_score"] is not None

    def test_url_argument_analysed(self):
        result = predict("Normal message", url="http://sbi-kyc.xyz")
        assert result["details"]["url_score"] is not None

    def test_no_exception_on_any_valid_message(self):
        messages = [
            "a",
            "🎉 🎊",
            "123456",
            "http://bit.ly/xyz",
            "Rs 500 debited",
        ]
        for msg in messages:
            try:
                result = predict(msg)
                assert isinstance(result, dict)
            except Exception as e:
                raise AssertionError(f"predict() raised {e!r} on input {msg!r}")

