"""Unit tests for deterministic SMS/WhatsApp message analysis."""

from app.schemas.analysis import RiskLevel
from app.services.message_analysis import ANALYSIS_METHOD, analyze_message


def test_benign_personal_message() -> None:
    res = analyze_message("Hi Mom, I reached home safely. Let's have dinner at 8 PM.")
    assert res.risk_score == 0
    assert res.risk_level == RiskLevel.LOW
    assert res.indicators == []
    assert res.analysis_method == ANALYSIS_METHOD


def test_benign_message_with_phone_number_not_overflagged() -> None:
    res = analyze_message("Call me at 9876543210 when you reach the metro station.")
    assert res.risk_score == 0
    assert res.risk_level == RiskLevel.LOW
    assert len(res.extracted_phone_numbers) == 1
    assert res.indicators == []


def test_benign_bank_safety_advisory_respects_negation() -> None:
    res = analyze_message(
        "Your SBI account statement for November is ready. "
        "Reminder: Never share your OTP, ATM PIN, or password with anyone. "
        "The bank never asks for OTP over phone."
    )
    assert res.risk_level == RiskLevel.LOW
    assert res.risk_score == 0
    indicator_ids = {ind.id for ind in res.indicators}
    assert "otp_pin_credential_request" not in indicator_ids
    assert "financial_org_impersonation" not in indicator_ids


def test_single_kyc_branch_reminder_stays_low_risk() -> None:
    res = analyze_message(
        "Please remember to update your KYC at your nearest branch next month."
    )
    assert res.risk_level == RiskLevel.LOW
    assert res.risk_score < 25
    assert "not indicate confirmed fraud" in res.summary.lower()


def test_fake_kyc_urgency_block_url_is_critical() -> None:
    res = analyze_message(
        "URGENT: Your bank account will be blocked today. "
        "Update your KYC immediately at https://kyc-update.example"
    )
    assert res.risk_level == RiskLevel.CRITICAL
    assert res.risk_score >= 75
    ids = {ind.id for ind in res.indicators}
    assert "account_block_threat" in ids
    assert "kyc_urgent_action_prompt" in ids
    assert "urgency_threat_language" in ids
    assert "url_phishing_structure" in ids
    assert res.extracted_urls[0].defanged_url.startswith("hxxps://")


def test_otp_request_with_threat_and_phone() -> None:
    res = analyze_message(
        "Dear SBI customer, share your 6-digit OTP immediately to avoid "
        "debit card block. Call 9876543210."
    )
    assert res.risk_level == RiskLevel.CRITICAL
    ids = {ind.id for ind in res.indicators}
    assert "otp_pin_credential_request" in ids
    assert "account_block_threat" in ids
    assert "urgency_threat_language" in ids
    assert "unverified_phone_in_alert" in ids


def test_standalone_otp_request_is_flagged() -> None:
    res = analyze_message("Please share your OTP with me right now.")
    assert res.risk_score >= 40
    assert res.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)
    assert any(ind.id == "otp_pin_credential_request" for ind in res.indicators)


def test_account_blocking_electricity_threat() -> None:
    res = analyze_message(
        "Final warning: Your electricity connection will be disconnected tonight "
        "due to unpaid bill. Call officer immediately at +91 9812345678."
    )
    assert res.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    ids = {ind.id for ind in res.indicators}
    assert "account_block_threat" in ids
    assert "urgency_threat_language" in ids


def test_suspicious_urls_shortener_brand_mismatch_and_apk() -> None:
    res = analyze_message(
        "Update HDFC PAN using https://hdfc-kyc-verify.xyz/app.apk or http://bit.ly/fakekyc"
    )
    assert res.risk_level == RiskLevel.CRITICAL
    ids = {ind.id for ind in res.indicators}
    assert "url_apk_download" in ids
    assert "url_phishing_structure" in ids
    assert "url_shortener_detected" in ids
    all_flags = {flag for url in res.extracted_urls for flag in url.flags}
    assert "brand_domain_mismatch" in all_flags
    assert "suspicious_tld" in all_flags
    assert "apk_download" in all_flags
    assert "url_shortener" in all_flags


def test_investment_scam_message() -> None:
    res = analyze_message(
        "Invest ₹5,000 today and receive guaranteed ₹50,000 in 7 days. "
        "Limited slots available! Join our Telegram group."
    )
    assert res.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    ids = {ind.id for ind in res.indicators}
    assert "unrealistic_guaranteed_returns" in ids
    assert "investment_scarcity_pressure" in ids
    assert "unofficial_messaging_lure" in ids
    assert any("SEBI" in rec for rec in res.recommendations)


def test_hinglish_kyc_otp_scam() -> None:
    res = analyze_message(
        "Aapka SBI bank khata aaj block ho jayega. "
        "Turant apna KYC update karein aur OTP batayein: http://bit.ly/3xyzFake"
    )
    assert res.risk_level == RiskLevel.CRITICAL
    ids = {ind.id for ind in res.indicators}
    assert "otp_pin_credential_request" in ids
    assert "account_block_threat" in ids
    assert "kyc_urgent_action_prompt" in ids
    assert "url_shortener_detected" in ids


def test_hindi_devanagari_scam() -> None:
    res = analyze_message(
        "आपका बैंक खाता आज बंद हो जाएगा। तुरंत KYC अपडेट करें और अपना ओटीपी बताएं।"
    )
    assert res.risk_level == RiskLevel.CRITICAL
    ids = {ind.id for ind in res.indicators}
    assert "otp_pin_credential_request" in ids
    assert "account_block_threat" in ids
    assert "kyc_urgent_action_prompt" in ids


def test_upi_refund_trap_and_remote_access() -> None:
    res = analyze_message(
        "To receive cashback refund of ₹2,500, install AnyDesk and enter your UPI PIN."
    )
    assert res.risk_level == RiskLevel.CRITICAL
    ids = {ind.id for ind in res.indicators}
    assert "upi_pin_refund_trap" in ids
    assert "remote_access_app_request" in ids


def test_lottery_and_digital_arrest_patterns() -> None:
    lottery = analyze_message(
        "Congratulations! You won ₹25 lakh in KBC lottery. Pay processing fee to claim your prize."
    )
    assert lottery.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    assert "lottery_prize_lure" in {ind.id for ind in lottery.indicators}

    arrest = analyze_message(
        "CBI officer warning: You are under digital arrest for money laundering. Transfer funds now."
    )
    assert arrest.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    assert "digital_arrest_threat" in {ind.id for ind in arrest.indicators}
