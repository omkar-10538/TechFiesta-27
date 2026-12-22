"""Unit tests for the offline phone number and caller-behaviour analyzer."""

from app.schemas.analysis import RiskLevel
from app.services.phone_analysis import analyze_phone


def test_valid_indian_mobile_number_returns_low_risk_and_metadata() -> None:
    result = analyze_phone("+91 98765 43210")
    assert result.risk_score == 0
    assert result.risk_level == RiskLevel.LOW
    assert result.indicators == []
    assert result.analysis_method == "deterministic_rules"
    assert result.phone_metadata is not None
    assert result.phone_metadata.is_valid_number is True
    assert result.phone_metadata.is_indian_number is True
    assert result.phone_metadata.is_international is False
    assert result.phone_metadata.region_code == "IN"
    assert result.phone_metadata.country_code == 91
    assert result.phone_metadata.number_type == "MOBILE"
    assert result.phone_metadata.e164 == "+919876543210"
    assert len(result.extracted_phone_numbers) == 1
    assert result.extracted_phone_numbers[0].is_valid_format is True
    assert result.extracted_phone_numbers[0].region == "IN"


def test_valid_indian_mobile_without_country_prefix_uses_default_in() -> None:
    result = analyze_phone("9876543210", country_code="IN")
    assert result.risk_score == 0
    assert result.risk_level == RiskLevel.LOW
    assert result.phone_metadata is not None
    assert result.phone_metadata.is_valid_number is True
    assert result.phone_metadata.region_code == "IN"


def test_invalid_number_flags_format_without_high_risk_false_positive() -> None:
    result = analyze_phone("12345", country_code="IN")
    assert result.phone_metadata is not None
    assert result.phone_metadata.is_valid_number is False
    assert result.extracted_phone_numbers[0].is_valid_format is False
    assert any(ind.id == "phone_invalid_format" for ind in result.indicators)
    assert result.risk_level == RiskLevel.LOW
    assert result.risk_score < 25


def test_international_number_handled_gracefully() -> None:
    result = analyze_phone("+1 415 555 2671")
    assert result.phone_metadata is not None
    assert result.phone_metadata.is_valid_number is True
    assert result.phone_metadata.region_code == "US"
    assert result.phone_metadata.country_code == 1
    assert result.phone_metadata.is_indian_number is False
    assert result.phone_metadata.is_international is True
    assert any(ind.id == "phone_international_number" for ind in result.indicators)
    # International number alone should not be classified as HIGH or CRITICAL risk
    assert result.risk_level == RiskLevel.LOW


def test_unfamiliar_valid_number_is_not_classified_as_fraudulent() -> None:
    result = analyze_phone(
        "+91 98200 12345",
        caller_description="Unfamiliar number called once, I do not recognize it.",
    )
    assert result.risk_score == 0
    assert result.risk_level == RiskLevel.LOW
    assert result.indicators == []
    assert result.phone_metadata is not None
    assert "cannot verify caller identity" in result.phone_metadata.identity_note.lower()
    assert "known scammer" not in result.summary.lower()


def test_otp_scam_description_detected() -> None:
    result = analyze_phone(
        "+91 98765 43210",
        caller_description="Caller asked me to share my OTP to complete verification.",
    )
    ids = {ind.id for ind in result.indicators}
    assert "phone_otp_pin_request" in ids
    assert result.risk_score >= 40
    assert result.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_fake_bank_support_call_with_blocking_threat_is_critical() -> None:
    result = analyze_phone(
        "+91 98765 43210",
        caller_description=(
            "A caller claiming to be bank support said my account will be blocked today "
            "and asked me to share my OTP and install AnyDesk immediately."
        ),
    )
    ids = {ind.id for ind in result.indicators}
    assert "phone_impersonation" in ids
    assert "phone_account_threat" in ids
    assert "phone_otp_pin_request" in ids
    assert "phone_remote_access" in ids
    assert result.risk_level == RiskLevel.CRITICAL
    assert result.risk_score >= 75


def test_payment_advance_fee_and_urgent_refund_scam_detected() -> None:
    result = analyze_phone(
        "+91 98765 43210",
        caller_description=(
            "Caller said I can claim your pending refund right now if I pay processing fee "
            "or scan the QR code to receive money immediately."
        ),
    )
    ids = {ind.id for ind in result.indicators}
    assert "phone_payment_advance_fee" in ids
    assert "phone_refund_lure" in ids
    assert "phone_urgency_pressure" in ids
    assert result.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_benign_caller_description_returns_low_risk() -> None:
    result = analyze_phone(
        "+91 98765 43210",
        caller_description="My colleague Rahul called to confirm tomorrow's 10am project meeting.",
    )
    assert result.risk_score == 0
    assert result.risk_level == RiskLevel.LOW
    assert result.indicators == []
