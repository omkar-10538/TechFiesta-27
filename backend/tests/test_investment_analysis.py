"""Unit tests for the offline investment scam analyzer."""

from app.schemas.analysis import RiskLevel
from app.services.investment_analysis import analyze_investment


def test_guaranteed_10x_returns_detected() -> None:
    result = analyze_investment(
        "Invest today for guaranteed returns of 10x returns with zero risk!"
    )
    ids = {ind.id for ind in result.indicators}
    assert "inv_guaranteed_returns" in ids
    assert "inv_unrealistic_profit" in ids
    assert result.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)
    assert result.risk_score >= 40


def test_doubling_money_in_seven_days_detected() -> None:
    result = analyze_investment(
        "Double your money in 7 days! Limited slots left, act fast!"
    )
    ids = {ind.id for ind in result.indicators}
    assert "inv_unrealistic_profit" in ids
    assert "inv_short_period_high_return" in ids
    assert "inv_limited_slots" in ids
    assert "inv_urgency_fomo" in ids
    assert result.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_vip_telegram_stock_tips_detected() -> None:
    result = analyze_investment(
        "Join our VIP Telegram group for sure-shot stock tips and 100% accuracy intraday calls.",
        platform="Telegram",
    )
    ids = {ind.id for ind in result.indicators}
    assert "inv_telegram_whatsapp_vip" in ids
    assert "inv_fake_stock_advisory" in ids
    assert result.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_fake_sebi_registration_claim_with_personal_transfer_detected() -> None:
    result = analyze_investment(
        "We are SEBI registered and guarantee 50% monthly profit. "
        "Transfer funds to my personal bank account today.",
        claimed_company="QuickProfit Advisors",
    )
    ids = {ind.id for ind in result.indicators}
    assert "inv_sebi_impersonation" in ids
    assert "inv_personal_account_transfer" in ids
    assert result.risk_level == RiskLevel.CRITICAL


def test_withdrawal_fee_demand_detected() -> None:
    result = analyze_investment(
        "Your profit is ready! Pay tax to withdraw and clear the withdrawal fee upfront."
    )
    ids = {ind.id for ind in result.indicators}
    assert "inv_advance_withdrawal_fee" in ids
    assert result.risk_score >= 40


def test_referral_based_scheme_detected() -> None:
    result = analyze_investment(
        "Refer and earn guaranteed daily income! Invite 3 friends to unlock level income in our binary plan."
    )
    ids = {ind.id for ind in result.indicators}
    assert "inv_ponzi_referral" in ids
    assert result.risk_score >= 30


def test_request_for_trading_otp_detected() -> None:
    result = analyze_investment(
        "Share your trading OTP and demat password so our algo bot can execute trades."
    )
    ids = {ind.id for ind in result.indicators}
    assert "inv_trading_credentials_otp" in ids
    assert result.risk_score >= 40


def test_legitimate_investment_education_is_low_risk() -> None:
    result = analyze_investment(
        "For educational purposes: over long-term investing horizons, a diversified equity "
        "mutual fund or index fund has historically delivered around 12% annualized returns, "
        "though investments are subject to market risk and never guaranteed."
    )
    assert result.risk_score == 0
    assert result.risk_level == RiskLevel.LOW
    assert result.indicators == []


def test_benign_financial_discussion_is_low_risk() -> None:
    result = analyze_investment(
        "I am comparing index funds and PPF for my long-term retirement savings."
    )
    assert result.risk_score == 0
    assert result.risk_level == RiskLevel.LOW
    assert result.indicators == []
