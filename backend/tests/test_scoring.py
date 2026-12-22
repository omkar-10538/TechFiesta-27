"""Unit tests for the deterministic risk-scoring engine."""

from app.schemas.analysis import Indicator, RiskLevel, Severity
from app.services.scoring import (
    CATEGORY_WEIGHT_CAP,
    MULTI_CATEGORY_BONUS,
    classify_risk,
    score_indicators,
)


def _ind(
    ind_id: str,
    category: str,
    severity: Severity,
    weight: int,
) -> Indicator:
    return Indicator(
        id=ind_id,
        category=category,
        title=f"Title {ind_id}",
        severity=severity,
        weight=weight,
        description="Test indicator",
        evidence=["sample"],
    )


def test_empty_indicators_score_zero_low() -> None:
    result = score_indicators([])
    assert result.risk_score == 0
    assert result.risk_level == RiskLevel.LOW
    assert result.indicators == []
    assert len(result.recommendations) >= 1


def test_deduplicates_indicators_by_id() -> None:
    ind = _ind("dup_rule", "urgency_pressure", Severity.MEDIUM, 15)
    result = score_indicators([ind, ind])
    assert len(result.indicators) == 1
    assert result.risk_score == 15
    assert result.risk_level == RiskLevel.LOW


def test_category_cap_limits_single_category_inflation() -> None:
    ind1 = _ind("r1", "suspicious_url", Severity.HIGH, 30)
    ind2 = _ind("r2", "suspicious_url", Severity.HIGH, 30)
    result = score_indicators([ind1, ind2])
    assert result.breakdown.base_score == CATEGORY_WEIGHT_CAP
    assert result.breakdown.combination_bonus == 0
    assert result.risk_score == CATEGORY_WEIGHT_CAP


def test_multi_category_bonus_requires_high_or_critical() -> None:
    low_a = _ind("a", "urgency_pressure", Severity.MEDIUM, 15)
    low_b = _ind("b", "contact_channel", Severity.LOW, 10)
    result_no_bonus = score_indicators([low_a, low_b])
    assert result_no_bonus.breakdown.combination_bonus == 0
    assert result_no_bonus.risk_score == 25

    high_a = _ind("c", "kyc_account_threat", Severity.HIGH, 24)
    result_with_bonus = score_indicators([high_a, low_a])
    assert result_with_bonus.breakdown.combination_bonus == MULTI_CATEGORY_BONUS
    assert result_with_bonus.risk_score == 49


def test_score_is_clamped_to_100() -> None:
    items = [
        _ind("i1", "sensitive_data", Severity.CRITICAL, 40),
        _ind("i2", "suspicious_url", Severity.CRITICAL, 35),
        _ind("i3", "kyc_account_threat", Severity.HIGH, 30),
        _ind("i4", "urgency_pressure", Severity.MEDIUM, 20),
    ]
    result = score_indicators(items)
    assert result.risk_score == 100
    assert result.risk_level == RiskLevel.CRITICAL
    assert any("1930" in rec for rec in result.recommendations)


def test_classify_risk_thresholds() -> None:
    assert classify_risk(0) == RiskLevel.LOW
    assert classify_risk(24) == RiskLevel.LOW
    assert classify_risk(25) == RiskLevel.MEDIUM
    assert classify_risk(49) == RiskLevel.MEDIUM
    assert classify_risk(50) == RiskLevel.HIGH
    assert classify_risk(74) == RiskLevel.HIGH
    assert classify_risk(75) == RiskLevel.CRITICAL
    assert classify_risk(100) == RiskLevel.CRITICAL
