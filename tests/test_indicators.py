"""
tests/test_indicators.py — Unit tests for indicators.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from indicators import analyze_text


class TestUrgencyDetection:
    def test_immediately_flagged(self):
        result = analyze_text("Call us immediately or your account will be blocked.")
        assert result["score"] > 0
        assert any("urgency" in w.lower() for w in result["warnings"])

    def test_urgent_flagged(self):
        result = analyze_text("URGENT: Your account will be deactivated.")
        assert "urgency" in result["matched"]


class TestSensitiveInfoDetection:
    def test_otp_request_flagged(self):
        result = analyze_text("Please share your OTP to complete verification.")
        assert "sensitive_info" in result["matched"]

    def test_do_not_share_otp_not_flagged(self):
        """Critical: 'Do not share OTP' must NOT trigger sensitive_info."""
        result = analyze_text("Your OTP is 482913. Do not share this OTP with anyone. -HDFC Bank")
        assert "sensitive_info" not in result["matched"]

    def test_never_share_otp_not_flagged(self):
        result = analyze_text("Never share your OTP or PIN with anyone. -Axis Bank")
        assert "sensitive_info" not in result["matched"]

    def test_enter_pin_flagged(self):
        result = analyze_text("Enter your UPI PIN to receive the refund.")
        assert "sensitive_info" in result["matched"]

    def test_share_cvv_flagged(self):
        result = analyze_text("Please provide your CVV to verify your card.")
        assert "sensitive_info" in result["matched"]


class TestPrizeDetection:
    def test_you_have_won_flagged(self):
        result = analyze_text("Congratulations! You have won Rs 25,00,000 in KBC lucky draw.")
        assert "prize" in result["matched"]

    def test_lottery_flagged(self):
        result = analyze_text("You are the lottery winner. Claim now.")
        assert "prize" in result["matched"]


class TestFinancialThreat:
    def test_kyc_flagged(self):
        result = analyze_text("Your KYC is not complete. Account may be blocked.")
        assert "financial_threat" in result["matched"]

    def test_income_tax_flagged(self):
        result = analyze_text("Income tax refund approved. Submit bank details.")
        assert "financial_threat" in result["matched"]


class TestScoreRange:
    def test_score_between_zero_and_one(self):
        for msg in [
            "URGENT: Share OTP immediately! You won a lottery. KYC expired. Pay Rs 199 fee.",
            "Hey, are we meeting for lunch?",
            "Your OTP is 482913. Do not share this with anyone.",
        ]:
            result = analyze_text(msg)
            assert 0.0 <= result["score"] <= 1.0

    def test_empty_message(self):
        result = analyze_text("")
        assert result["score"] == 0.0
        assert result["warnings"] == []

    def test_normal_chat_low_score(self):
        result = analyze_text("Hey, are we still meeting for lunch tomorrow at 1?")
        assert result["score"] < 0.3

