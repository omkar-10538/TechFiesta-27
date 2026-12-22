"""Deterministic, explainable risk-scoring engine for ScamShield.

All module detectors (message, URL, QR/UPI, phone, investment) produce
structured ``Indicator`` objects and delegate scoring, classification,
and action-recommendation assembly to this module.
"""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass

from app.schemas.analysis import Indicator, RiskLevel, ScoreBreakdown, Severity

# Transparent default weights by severity (rules may provide tailored weights
# within a sensible band when needed, while staying explainable).
SEVERITY_DEFAULT_WEIGHTS: dict[Severity, int] = {
    Severity.LOW: 10,
    Severity.MEDIUM: 20,
    Severity.HIGH: 30,
    Severity.CRITICAL: 40,
}

# Maximum score contribution allowed from a single indicator category so that
# multiple overlapping keywords in one category cannot dominate the result.
CATEGORY_WEIGHT_CAP = 45

# Additional escalation score when a HIGH/CRITICAL signal co-occurs with at
# least one other distinct risk category (typical social-engineering pattern).
MULTI_CATEGORY_BONUS = 10

# Classification thresholds (inclusive lower bounds).
RISK_THRESHOLDS: list[tuple[int, RiskLevel]] = [
    (75, RiskLevel.CRITICAL),
    (50, RiskLevel.HIGH),
    (25, RiskLevel.MEDIUM),
    (0, RiskLevel.LOW),
]

_CATEGORY_RECOMMENDATIONS: dict[str, list[str]] = {
    "sensitive_data": [
        "Never share OTPs, UPI PINs, CVVs, ATM PINs, passwords, or remote-access codes with anyone.",
    ],
    "kyc_account_threat": [
        "Do not update KYC or unblock accounts through links or numbers sent in SMS/WhatsApp messages.",
        "Open your bank's official mobile app directly or visit a branch to check account status.",
    ],
    "urgency_pressure": [
        "Pause before acting—scammers use tight deadlines and fear of penalties to rush decisions.",
    ],
    "suspicious_url": [
        "Do not click suspicious, shortened, or unfamiliar links, and never install APK files from messages.",
        "Verify websites by typing the official bank or service address directly in your browser.",
    ],
    "impersonation": [
        "Verify the sender independently using the official customer-care number printed on your card, statement, or official website.",
    ],
    "contact_channel": [
        "Be cautious of personal mobile numbers included in unsolicited financial messages; confirm via official channels.",
    ],
    "investment_fraud": [
        "Be skeptical of guaranteed, fixed, or unusually fast returns—no legitimate investment guarantees risk-free profits.",
        "Check whether the entity or advisor is registered with SEBI before investing.",
    ],
    "payment_request": [
        "Remember: entering your UPI PIN or approving a collect request sends money out—you never need a PIN to receive money or refunds.",
    ],
    "reward_job_lure": [
        "Legitimate employers and lotteries do not require upfront fees, deposits, or task payments via Telegram/WhatsApp.",
    ],
    "remote_access": [
        "Do not install screen-sharing or remote-access apps (such as AnyDesk or TeamViewer) on someone else's instructions.",
    ],
    "legal_threat": [
        "Police, CBI, customs, and courts do not conduct 'digital arrests' or demand money transfers over phone or video calls.",
    ],
    "url_transport": [
        "Avoid entering passwords or payment details on plain HTTP pages; look for HTTPS on official sites.",
    ],
    "url_redirect": [
        "Avoid clicking shortened or redirected links from unsolicited messages unless you know the true destination.",
    ],
    "url_obfuscation": [
        "Be cautious of links using IP addresses, '@' symbols, punycode, non-standard ports, or unusual characters to mask the real website.",
    ],
    "url_structure": [
        "Read the registered domain right before the ending (.com, .in, .gov.in) carefully—subdomains can be crafted to look official.",
    ],
    "url_impersonation": [
        "Type the official bank, government, or service domain directly into your browser instead of trusting lookalike links.",
    ],
    "url_parameters": [
        "Do not follow links that embed sensitive fields (OTP, PIN, password, Aadhaar/PAN) or redirect to unfamiliar external sites.",
    ],
    "upi_structure": [
        "Check that the payment URI includes a valid recipient UPI ID, payee name, and INR currency before proceeding.",
    ],
    "upi_amount": [
        "Double-check the exact pre-filled amount inside your UPI app before entering your PIN—scammers sometimes embed inflated figures.",
    ],
    "upi_context": [
        "Remember: you never need to scan a QR code, approve a collect request, or enter your UPI PIN to receive money, refunds, or cashback.",
    ],
    "upi_identity": [
        "ScamShield cannot verify who actually owns a UPI ID. Confirm the recipient name shown by your bank/UPI app before approving any payment.",
    ],
    "phone_format": [
        "Double-check the phone number for typos; callers using masked or malformed caller IDs should be verified via an official number.",
    ],
    "phone_type": [
        "Be cautious of unexpected international, VoIP, or premium-rate calls—verify the caller's identity through an official channel before calling back or sharing information.",
    ],
    "investment_withdrawal_fee": [
        "Do not pay upfront 'tax', 'clearance', 'conversion', or 'withdrawal' fees to unlock profits—legitimate brokers deduct statutory charges or settle directly.",
    ],
    "investment_ponzi_referral": [
        "Be wary of schemes where earnings depend on recruiting new members or referral tiers rather than transparent, regulated underlying assets.",
    ],
}

_LOW_RISK_DEFAULTS = [
    "No strong scam patterns were detected, though staying cautious with unexpected requests is always wise.",
    "Verify any financial or account request directly through official apps or websites.",
]

_HIGH_RISK_ESCALATION = (
    "If you have already clicked a link, shared credentials, or sent money, "
    "contact your bank immediately, call the national cybercrime helpline 1930, "
    "and report the incident at https://cybercrime.gov.in."
)


@dataclass(frozen=True)
class ScoringResult:
    """Output returned by ``score_indicators``."""

    risk_score: int
    risk_level: RiskLevel
    indicators: list[Indicator]
    recommendations: list[str]
    breakdown: ScoreBreakdown


def classify_risk(score: int) -> RiskLevel:
    """Map a 0–100 numeric score to a ``RiskLevel`` tier."""
    clamped = max(0, min(100, int(score)))
    for threshold, level in RISK_THRESHOLDS:
        if clamped >= threshold:
            return level
    return RiskLevel.LOW


def _severity_rank(severity: Severity) -> int:
    return {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
    }[severity]


def build_recommendations(
    indicators: Sequence[Indicator],
    risk_level: RiskLevel,
) -> list[str]:
    """Assemble deduplicated, plain-language recommended actions."""
    if not indicators:
        return list(_LOW_RISK_DEFAULTS)

    ordered_recommendations: list[str] = []
    seen: set[str] = set()

    # Prioritize recommendations for higher-severity indicators first.
    sorted_indicators = sorted(
        indicators,
        key=lambda item: (_severity_rank(item.severity), item.weight),
        reverse=True,
    )
    for indicator in sorted_indicators:
        for advice in _CATEGORY_RECOMMENDATIONS.get(indicator.category, []):
            if advice not in seen:
                seen.add(advice)
                ordered_recommendations.append(advice)

    if risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        if _HIGH_RISK_ESCALATION not in seen:
            ordered_recommendations.append(_HIGH_RISK_ESCALATION)
    elif risk_level == RiskLevel.LOW and not ordered_recommendations:
        ordered_recommendations.extend(_LOW_RISK_DEFAULTS)
    elif risk_level == RiskLevel.LOW:
        ordered_recommendations.append(
            "Verify the sender through official channels before responding or clicking links."
        )

    return ordered_recommendations


def score_indicators(indicators: Sequence[Indicator]) -> ScoringResult:
    """Deterministically calculate a 0–100 risk score from detected indicators.

    Rules:
    1. Deduplicate indicators by ``id``.
    2. Sum weights per category, capped at ``CATEGORY_WEIGHT_CAP`` per category.
    3. Add ``MULTI_CATEGORY_BONUS`` when >= 2 distinct categories trigger and at
       least one indicator is ``HIGH`` or ``CRITICAL``.
    4. Clamp final score to ``[0, 100]`` and classify into LOW/MEDIUM/HIGH/CRITICAL.
    """
    unique_by_id: dict[str, Indicator] = {}
    for indicator in indicators:
        if indicator.id not in unique_by_id:
            unique_by_id[indicator.id] = indicator

    deduped = sorted(
        unique_by_id.values(),
        key=lambda item: (_severity_rank(item.severity), item.weight, item.id),
        reverse=True,
    )

    category_totals: dict[str, int] = defaultdict(int)
    has_high_or_critical = False
    for indicator in deduped:
        weight = indicator.weight
        category_totals[indicator.category] += weight
        if indicator.severity in (Severity.HIGH, Severity.CRITICAL):
            has_high_or_critical = True

    base_score = sum(
        min(total, CATEGORY_WEIGHT_CAP) for total in category_totals.values()
    )
    distinct_categories = sorted(category_totals.keys())

    combination_bonus = (
        MULTI_CATEGORY_BONUS
        if len(distinct_categories) >= 2 and has_high_or_critical
        else 0
    )

    raw_total = base_score + combination_bonus
    final_score = max(0, min(100, raw_total))
    risk_level = classify_risk(final_score)
    recommendations = build_recommendations(deduped, risk_level)

    breakdown = ScoreBreakdown(
        base_score=base_score,
        combination_bonus=combination_bonus,
        raw_total=raw_total,
        final_score=final_score,
        distinct_categories=distinct_categories,
    )

    return ScoringResult(
        risk_score=final_score,
        risk_level=risk_level,
        indicators=deduped,
        recommendations=recommendations,
        breakdown=breakdown,
    )


def build_summary(
    risk_level: RiskLevel,
    risk_score: int,
    indicators: Sequence[Indicator],
    subject: str = "message",
) -> str:
    """Create a plain-language summary that avoids overclaiming confirmed fraud."""
    count = len(indicators)
    if count == 0:
        return (
            f"No common scam indicators were detected in this {subject}. "
            "Because automated checks cannot catch every threat, always stay cautious "
            "with unexpected financial requests."
        )

    indicator_word = "indicator" if count == 1 else "indicators"
    top_titles = ", ".join(item.title.lower() for item in indicators[:3])

    if risk_level == RiskLevel.CRITICAL:
        return (
            f"Multiple high-concern scam indicators were detected ({count} {indicator_word}, "
            f"score {risk_score}/100), including {top_titles}. Treat this {subject} as highly "
            "suspicious and verify independently through official channels before taking action."
        )
    if risk_level == RiskLevel.HIGH:
        return (
            f"Strong suspicious patterns were detected ({count} {indicator_word}, "
            f"score {risk_score}/100), including {top_titles}. Do not act on this {subject} "
            "until you confirm it directly with the official organization."
        )
    if risk_level == RiskLevel.MEDIUM:
        return (
            f"Some suspicious patterns were detected ({count} {indicator_word}, "
            f"score {risk_score}/100), including {top_titles}. Exercise caution and verify "
            "the claim independently—these signals alone do not confirm fraud."
        )
    return (
        f"Only mild indicator(s) were detected ({count} {indicator_word}, "
        f"score {risk_score}/100), such as {top_titles}. This does not indicate confirmed "
        "fraud, but it is good practice to verify unexpected financial notices officially."
    )
