"""Real-world validation suite across all five ScamShield scanners and scoring invariants."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from PIL import Image
import zxingcpp

from app.core.config import Settings
from app.schemas.analysis import Indicator, RiskLevel, Severity
from app.services.gemini_explainer import enrich_with_gemini_explanation
from app.services.investment_analysis import analyze_investment
from app.services.message_analysis import analyze_message
from app.services.phone_analysis import analyze_phone
from app.services.qr_analysis import QrProcessingError, analyze_qr_image, analyze_upi
from app.services.scoring import RISK_THRESHOLDS, classify_risk, score_indicators
from app.services.url_analysis import analyze_url


def _make_qr_png(payload: str) -> bytes:
    matrix = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    img = Image.fromarray(matrix.to_image(scale=6)).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


# --- 1. Message Scanner ---


def test_message_real_world_scenarios() -> None:
    kyc = analyze_message(
        "Dear customer, your PAN KYC is pending. Update at https://kyc-update.xyz/sbi immediately."
    )
    assert kyc.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    block = analyze_message(
        "ALERT: Your SBI bank account will be blocked within 2 hours due to incomplete KYC."
    )
    assert block.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    otp = analyze_message(
        "Please share your 6-digit OTP to reverse the unauthorized debit on your card."
    )
    assert otp.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)

    lottery = analyze_message(
        "Congratulations! You won a Rs 25,00,000 lottery prize. Pay Rs 1,999 processing fee to claim."
    )
    assert lottery.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    normal_bank = analyze_message(
        "Your A/c XX1234 is debited by INR 450.00 at Metro Mart. Never share OTP or PIN with anyone."
    )
    assert normal_bank.risk_level == RiskLevel.LOW

    normal_chat = analyze_message("Hi, let's meet at 6 pm near MG Road metro station.")
    assert normal_chat.risk_level == RiskLevel.LOW
    assert normal_chat.risk_score == 0


# --- 2. URL Scanner ---


def test_url_real_world_scenarios() -> None:
    suspicious_bank = analyze_url("https://hdfc-kyc-update.xyz/login?otp=123")
    assert suspicious_bank.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    ip_url = analyze_url("http://192.168.10.25:8080/netbanking/login")
    assert ip_url.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    misleading_sub = analyze_url("https://www.sbi.co.in.verify-account.top/signin")
    assert misleading_sub.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    legit_https = analyze_url("https://www.rbi.org.in/Scripts/FAQView.aspx")
    assert legit_https.risk_level == RiskLevel.LOW
    assert legit_https.risk_score == 0

    encoded_url = analyze_url("https://example.com/%70%68%69%73%68/login?redirect=https://evil.xyz")
    assert encoded_url.risk_score > 0


# --- 3. QR & UPI Scanner ---


def test_qr_upi_real_world_scenarios() -> None:
    valid_upi = analyze_upi("upi://pay?pa=merchant@okicici&pn=LocalStore&am=250&cu=INR")
    assert valid_upi.upi_metadata is not None
    assert valid_upi.upi_metadata.is_valid_structure is True
    assert valid_upi.risk_level == RiskLevel.LOW

    malformed_upi = analyze_upi("upi://pay?pn=NoVpaGiven&am=invalid")
    assert malformed_upi.upi_metadata is not None
    assert malformed_upi.upi_metadata.is_valid_structure is False
    assert malformed_upi.risk_score > 0

    suspicious_qr_bytes = _make_qr_png("upi://pay?pa=claim-refund@okaxis&am=4999&tn=refund")
    suspicious_qr = analyze_qr_image(suspicious_qr_bytes)
    assert suspicious_qr.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    with pytest.raises(QrProcessingError):
        analyze_qr_image(b"not-a-valid-png-or-jpeg")

    benign_qr_bytes = _make_qr_png("WIFI:S:CafeGuest;T:WPA;P:welcome123;;")
    benign_qr = analyze_qr_image(benign_qr_bytes)
    assert benign_qr.risk_level == RiskLevel.LOW


# --- 4. Phone Scanner ---


def test_phone_real_world_scenarios() -> None:
    bank_claim = analyze_phone(
        "+91 98765 43210",
        caller_description="Caller claiming to be bank employee asked to verify KYC.",
    )
    assert bank_claim.risk_score >= 30

    otp_demand = analyze_phone(
        "+91 98765 43210",
        caller_description="Caller demanded my OTP to cancel a transaction.",
    )
    assert otp_demand.risk_score >= 40

    acct_threat = analyze_phone(
        "+91 98765 43210",
        caller_description="Caller threatened that my bank account will be suspended today.",
    )
    assert acct_threat.risk_score >= 30

    delivery = analyze_phone(
        "+91 98765 43210",
        caller_description="Courier delivery person called asking for gate code at apartment.",
    )
    assert delivery.risk_level == RiskLevel.LOW

    unknown_quiet = analyze_phone("+91 98200 11223", caller_description="")
    assert unknown_quiet.risk_level == RiskLevel.LOW
    assert unknown_quiet.risk_score == 0


# --- 5. Investment Scanner ---


def test_investment_real_world_scenarios() -> None:
    guaranteed = analyze_investment("Guaranteed 5x returns with zero risk! Invest today.")
    assert guaranteed.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    fake_sebi = analyze_investment(
        "SEBI registered advisor promising 100% sure-shot profit. Transfer to personal bank account."
    )
    assert fake_sebi.risk_level == RiskLevel.CRITICAL

    vip_tg = analyze_investment(
        "Join our VIP Telegram group for jackpot intraday stock tips!",
        platform="Telegram",
    )
    assert vip_tg.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)

    ponzi = analyze_investment(
        "Refer and earn daily income! Invite 5 friends to unlock binary plan level income."
    )
    assert ponzi.risk_score >= 30

    edu = analyze_investment(
        "For educational purposes: diversified mutual funds have historically delivered 12% CAGR, "
        "subject to market risk and never guaranteed."
    )
    assert edu.risk_level == RiskLevel.LOW
    assert edu.risk_score == 0


# --- 6. Risk Scoring Invariants & Gemini Non-Override ---


def test_scoring_thresholds_and_bounds_hold() -> None:
    for score in range(0, 105):
        level = classify_risk(score)
        expected = next(lvl for thresh, lvl in RISK_THRESHOLDS if min(100, score) >= thresh)
        assert level == expected

    many = [
        Indicator(
            id=f"ind_{i}",
            category=f"cat_{i % 3}",
            title=f"Indicator {i}",
            severity=Severity.CRITICAL,
            weight=40,
            description="Test",
        )
        for i in range(10)
    ]
    res = score_indicators(many)
    assert 0 <= res.risk_score <= 100
    assert res.risk_level == RiskLevel.CRITICAL


@pytest.mark.asyncio
async def test_gemini_cannot_downgrade_critical_or_alter_score() -> None:
    base = analyze_message(
        "URGENT: Your bank account will be blocked today! Share OTP at https://kyc.evil.xyz"
    )
    assert base.risk_level == RiskLevel.CRITICAL

    mock_client = MagicMock()
    mock_client.aio.models.generate_content = AsyncMock(
        return_value=SimpleNamespace(
            text=json.dumps(
                {
                    "summary_explanation": "Looks harmless.",
                    "risk_score": 5,
                    "risk_level": "LOW",
                    "indicator_explanations": [],
                    "contextual_observations": ["Context note"],
                    "recommended_actions": ["Stay safe"],
                    "uncertainty_and_limitations": "Automated check.",
                }
            )
        )
    )
    settings = Settings(gemini_api_key="fake-key", gemini_model="gemini-3.8-flash")
    with patch("app.services.gemini_explainer._create_client", return_value=mock_client):
        enriched = await enrich_with_gemini_explanation("message", base, settings=settings)

    assert enriched.risk_score == base.risk_score
    assert enriched.risk_level == RiskLevel.CRITICAL
    assert enriched.indicators == base.indicators
