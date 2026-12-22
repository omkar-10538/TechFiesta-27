"""Deterministic, offline investment scam analysis module.

Supports English, Hindi (Devanagari), and Hinglish investment-scam patterns.
Distinguishes educational/advisory-warning financial content from active
suspicious investment solicitations, and never logs raw user submissions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.schemas.analysis import AnalysisResponse, Indicator, Severity
from app.services.scoring import build_summary, score_indicators

ANALYSIS_METHOD = "deterministic_rules"

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_WS_RE = re.compile(r"\s+")

# Educational / warning / negation cues so legitimate financial literacy or
# scam-awareness text is not misclassified as an active scam pitch.
_SAFETY_NEGATION_RE = re.compile(
    r"(?i)("
    r"never\s+(?:guaranteed|share|pay|send)|"
    r"not\s+guaranteed|no\s+guaranteed|"
    r"subject\s+to\s+market\s+risk|"
    r"past\s+performance\s+(?:is\s+not|does\s+not)|"
    r"(?:beware|watch\s+out|avoid|report|spot)\s+(?:of\s+)?(?:fake|scam|fraud|schemes?)|"
    r"check\s+(?:whether|if)\s+.*?\bsebi\b|"
    r"verify\s+sebi\s+registration|"
    r"never\s+ask\s+for\s+(?:otp|password|pin)"
    r")"
)

_EDUCATIONAL_CONTEXT_RE = re.compile(
    r"(?i)\b(?:"
    r"educational\s+purposes?|financial\s+literacy|compound\s+interest|"
    r"diversified\s+(?:portfolio|equity|mutual\s+fund)|index\s+funds?|"
    r"long[- ]term\s+(?:investing|wealth|retirement)|"
    r"historically\s+delivered|annualized\s+returns?|cagr|"
    r"market\s+risks?|asset\s+allocation|systematic\s+investment\s+plan"
    r")\b"
)

_SOLICITATION_CUE_RE = re.compile(
    r"(?i)\b(?:"
    r"invest\s+(?:now|today)|join\s+(?:now|today|vip|our\s+group)|"
    r"limited\s+(?:slots|seats|spots)|dm\s+me|ping\s+me|whatsapp\s+us|"
    r"deposit\s+(?:now|today)|pay\s+(?:now|fee|tax)|"
    r"double\s+your\s+money|100%\s*(?:sure|guaranteed)|"
    r"withdrawal\s+fee|refer\s+and\s+earn"
    r")\b"
)


@dataclass(frozen=True)
class _InvestmentRule:
    id: str
    category: str
    title: str
    severity: Severity
    weight: int
    description: str
    pattern: re.Pattern[str]
    respect_safety_negation: bool = False


_INVESTMENT_RULES: tuple[_InvestmentRule, ...] = (
    _InvestmentRule(
        id="inv_guaranteed_returns",
        category="investment_fraud",
        title="Guaranteed or risk-free return promise",
        severity=Severity.HIGH,
        weight=30,
        description=(
            "The offer promises guaranteed, fixed, or risk-free profits. Legitimate "
            "market-linked investments carry risk and cannot guarantee returns."
        ),
        pattern=re.compile(
            r"(?i)(?:\b(?:"
            r"guaranteed\s+(?:returns?|profits?|income|payouts?|gains?)|"
            r"100%\s*(?:guaranteed|risk[- ]?free|sure[- ]?shot|safe\s+returns?|profit)|"
            r"risk[- ]?free\s+(?:returns?|profits?|investment|trading)|"
            r"zero\s+risk|no\s+loss\s+(?:trading|strategy|guarantee)|"
            r"fixed\s+(?:daily|weekly|monthly)\s+(?:returns?|profit|income)|"
            r"pakka\s+(?:profit|munafa|return)"
            r")\b|गारंटीड\s*रिटर्न|बिना\s*रिस्क|पक्का\s*मुनाफा)"
        ),
        respect_safety_negation=True,
    ),
    _InvestmentRule(
        id="inv_unrealistic_profit",
        category="investment_fraud",
        title="Unrealistic profit or multiplier claim",
        severity=Severity.HIGH,
        weight=30,
        description=(
            "The offer advertises extreme multipliers (such as 2x–100x) or unusually high "
            "short-term percentage returns, a hallmark of fraudulent investment schemes."
        ),
        pattern=re.compile(
            r"(?i)(?:\b(?:"
            r"(?:2x|3x|4x|5x|10x|20x|50x|100x)\s*(?:returns?|profit|money|gains?|growth)?|"
            r"(?:100|200|300|500|1000)\s*%\s*(?:returns?|profit|gain|roi)|"
            r"double\s+(?:your\s+)?money|triple\s+(?:your\s+)?money|"
            r"paisa\s+(?:double|doguna)|"
            r"(?:daily|weekly)\s+(?:5|10|15|20|25|30|50|100)\s*%\s*(?:return|profit)?|"
            r"invest\s+(?:₹|rs\.?|inr)\s*[\d,]+\s*(?:and\s+)?(?:get|earn|receive)\s+(?:₹|rs\.?|inr)\s*[\d,]+"
            r")\b|पैसा\s*डबल|दोगुना\s*पैसा)"
        ),
        respect_safety_negation=True,
    ),
    _InvestmentRule(
        id="inv_short_period_high_return",
        category="investment_fraud",
        title="High returns promised in a very short timeframe",
        severity=Severity.HIGH,
        weight=30,
        description=(
            "Promising rapid wealth multiplication within hours or days is strongly "
            "associated with advance-fee and Ponzi scams."
        ),
        pattern=re.compile(
            r"(?i)(?:\b(?:"
            r"(?:in|within)\s+(?:just\s+)?(?:\d+|one|two|three|seven|ten)\s+"
            r"(?:hours?|hrs?|days?|weeks?)|"
            r"in\s+24\s*hours|in\s+48\s*hours|in\s+7\s*days|"
            r"\d+\s*(?:din|ghante)\s*mein\s*(?:double|profit|return)"
            r")\b|\d+\s*दिनों\s*में)"
        ),
        respect_safety_negation=True,
    ),
    _InvestmentRule(
        id="inv_urgency_fomo",
        category="urgency_pressure",
        title="Artificial urgency and FOMO pressure",
        severity=Severity.MEDIUM,
        weight=20,
        description=(
            "The pitch pressures you to act immediately or fear missing out, leaving "
            "no time to verify credentials or consult an independent advisor."
        ),
        pattern=re.compile(
            r"(?i)(?:\b(?:"
            r"act\s+fast|hurry\s+up|last\s+chance|don['’]t\s+miss\s+out|"
            r"offer\s+(?:ends|expires)\s+(?:today|tonight|soon)|"
            r"invest\s+(?:today|right\s+now|immediately)|"
            r"jaldi\s+karo|aaj\s+hi\s+invest|abhi\s+join"
            r")\b|जल्दी\s*करें|आज\s*ही\s*निवेश)"
        ),
    ),
    _InvestmentRule(
        id="inv_limited_slots",
        category="urgency_pressure",
        title="Limited-slot or exclusive-batch scarcity claim",
        severity=Severity.MEDIUM,
        weight=20,
        description=(
            "Scammers use artificial scarcity ('limited slots', 'first 10 investors') "
            "to rush victims into depositing funds."
        ),
        pattern=re.compile(
            r"(?i)(?:\b(?:"
            r"limited\s+(?:slots?|seats?|spots?|members?)|"
            r"only\s+\d+\s+(?:slots?|seats?|spots?)\s*(?:left|remaining)?|"
            r"first\s+\d+\s+(?:investors?|members?|people)|"
            r"slots?\s+filling\s+fast|exclusive\s+batch"
            r")\b|सीमित\s*सीटें)"
        ),
    ),
    _InvestmentRule(
        id="inv_telegram_whatsapp_vip",
        category="contact_channel",
        title="Telegram or WhatsApp VIP investment group solicitation",
        severity=Severity.HIGH,
        weight=25,
        description=(
            "Fraudulent stock and crypto schemes frequently operate through invite-only "
            "Telegram or WhatsApp 'VIP' signal groups outside regulated brokerages."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:telegram|whatsapp|wa)\s*(?:vip|premium|paid|signal|trading|stock|tips?)\s*(?:group|channel|club)?|"
            r"vip\s*(?:telegram|whatsapp)\s*(?:group|channel)|"
            r"join\s+(?:our\s+)?(?:vip|telegram|whatsapp)\s*(?:group|channel)|"
            r"(?:t\.me|wa\.me|chat\.whatsapp\.com)/\S+"
            r")\b"
        ),
    ),
    _InvestmentRule(
        id="inv_fake_stock_advisory",
        category="investment_fraud",
        title="Suspicious sure-shot stock or trading advisory claim",
        severity=Severity.HIGH,
        weight=25,
        description=(
            "Claims of 'jackpot' intraday calls, insider tips, or 100% accurate trading "
            "signals are commonly used by unregistered advisory scams."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"sure[- ]?shot\s*(?:intraday\s*)?(?:stock|option|nifty|bank\s*nifty)?\s*(?:calls?|tips?|trades?)|"
            r"jackpot\s*(?:intraday\s*)?(?:stock\s*)?(?:calls?|tips?|trades?)|"
            r"insider\s*(?:stock\s*)?(?:tip|info|news)|"
            r"operator[- ]?(?:driven|stock|game)|"
            r"100%\s*(?:accuracy|accurate)\s*(?:calls?|tips?|signals?)|"
            r"algo\s*(?:bot|trading)\s*guaranteed"
            r")\b"
        ),
    ),
    _InvestmentRule(
        id="inv_sebi_impersonation",
        category="impersonation",
        title="Unverified SEBI or regulatory approval claim",
        severity=Severity.HIGH,
        weight=30,
        description=(
            "The offer claims SEBI registration or regulatory backing. Scammers often "
            "fabricate SEBI registration numbers or impersonate registered entities—"
            "always verify directly on sebi.gov.in."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"sebi[- ]?(?:registered|approved|certified|verified|backed|licensed)|"
            r"rbi[- ]?(?:approved|backed)\s+(?:investment|scheme|trading)|"
            r"sebi\s+(?:officer|official|registration\s*(?:no|number|#)?)"
            r")\b"
        ),
        respect_safety_negation=True,
    ),
    _InvestmentRule(
        id="inv_personal_account_transfer",
        category="payment_request",
        title="Request to transfer funds to a personal account or UPI",
        severity=Severity.CRITICAL,
        weight=35,
        description=(
            "Legitimate regulated brokers and mutual funds never ask you to transfer "
            "investment funds to an individual's personal bank account or personal UPI ID."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:transfer|send|deposit|pay)\s+(?:money|funds?|amount)?\s*(?:to|into)\s+"
            r"(?:my|a|this|an)?\s*(?:personal\s+(?:bank\s+)?account|personal\s+upi|individual\s+account|manager['’]s?\s+account|agent['’]s?\s+upi)|"
            r"personal\s+(?:bank\s+)?account\s+(?:transfer|deposit)"
            r")\b"
        ),
    ),
    _InvestmentRule(
        id="inv_advance_withdrawal_fee",
        category="investment_withdrawal_fee",
        title="Advance fee or withdrawal-fee demand",
        severity=Severity.CRITICAL,
        weight=40,
        description=(
            "Demanding an upfront 'withdrawal fee', 'tax', 'GST', or 'clearance charge' "
            "before releasing supposed profits is a classic advance-fee investment scam."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:withdrawal|withdraw|release|unlock|clearance|conversion|activation)\s*(?:fee|charge|tax|deposit)|"
            r"(?:pay|deposit)\s+(?:tax|gst|tds|commission|fee)\s+(?:first|upfront|to\s+withdraw|before\s+withdrawal)|"
            r"advance\s*(?:fee|commission|tax)\s*(?:to\s+withdraw|for\s+payout)?"
            r")\b"
        ),
    ),
    _InvestmentRule(
        id="inv_ponzi_referral",
        category="investment_ponzi_referral",
        title="Ponzi or referral-based recruitment structure",
        severity=Severity.HIGH,
        weight=30,
        description=(
            "Returns that depend on recruiting new members, downlines, or referral chains "
            "are characteristic of Ponzi and pyramid schemes."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"refer\s*(?:and|&)\s*earn\s*(?:guaranteed|daily|passive|unlimited)|"
            r"(?:invite|recruit|add)\s+\d+\s+(?:friends?|members?|people)\s*(?:to\s+(?:earn|unlock|withdraw))?|"
            r"downline|upline|binary\s+plan|level\s+income|chain\s+system|ponzi|pyramid\s+scheme"
            r")\b"
        ),
    ),
    _InvestmentRule(
        id="inv_trading_credentials_otp",
        category="sensitive_data",
        title="Request for trading credentials, password, or OTP",
        severity=Severity.CRITICAL,
        weight=40,
        description=(
            "The offer asks for your demat/broker password, API keys, PIN, or OTP. "
            "Never share account credentials or OTPs with any advisor or group."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:share|send|give|enter|provide)\s+(?:your\s+)?(?:trading|demat|broker|account)?\s*"
            r"(?:otp|password|pin|mpin|login\s*details|credentials|api\s*key)|"
            r"trading\s*otp|demat\s*password"
            r")\b"
        ),
        respect_safety_negation=True,
    ),
)


def _normalize_text(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return _WS_RE.sub(" ", cleaned).strip()


def _is_pure_educational_context(normalized_offer: str) -> bool:
    """Return True when the text is clearly educational/literacy content without a pitch."""
    has_educational = bool(_EDUCATIONAL_CONTEXT_RE.search(normalized_offer))
    has_solicitation = bool(_SOLICITATION_CUE_RE.search(normalized_offer))
    return has_educational and not has_solicitation


def analyze_investment(
    investment_offer: str,
    platform: str | None = None,
    claimed_company: str | None = None,
) -> AnalysisResponse:
    """Analyze an investment offer and optional platform/company context offline."""
    normalized_offer = _normalize_text(investment_offer)
    normalized_platform = _normalize_text(platform) if platform else ""
    normalized_company = _normalize_text(claimed_company) if claimed_company else ""

    has_safety_negation = bool(_SAFETY_NEGATION_RE.search(normalized_offer))
    is_educational = _is_pure_educational_context(normalized_offer)

    # Combine offer + optional platform/company context for cross-field rules
    combined_context = " ".join(
        part for part in (normalized_offer, normalized_platform, normalized_company) if part
    )

    indicators: list[Indicator] = []
    if not is_educational:
        for rule in _INVESTMENT_RULES:
            if rule.respect_safety_negation and has_safety_negation:
                continue

            search_target = (
                combined_context
                if rule.id in ("inv_telegram_whatsapp_vip", "inv_sebi_impersonation")
                else normalized_offer
            )
            matches = [m.group(0).strip() for m in rule.pattern.finditer(search_target)]
            if not matches:
                continue

            unique_evidence = list(dict.fromkeys(matches))[:5]
            indicators.append(
                Indicator(
                    id=rule.id,
                    category=rule.category,
                    title=rule.title,
                    severity=rule.severity,
                    weight=rule.weight,
                    description=rule.description,
                    evidence=unique_evidence,
                )
            )

        # If platform explicitly says Telegram/WhatsApp and the offer has other scam cues
        if (
            normalized_platform
            and any(p in normalized_platform.lower() for p in ("telegram", "whatsapp"))
            and indicators
            and not any(ind.id == "inv_telegram_whatsapp_vip" for ind in indicators)
        ):
            indicators.append(
                Indicator(
                    id="inv_telegram_whatsapp_vip",
                    category="contact_channel",
                    title="Investment solicitation via Telegram or WhatsApp",
                    severity=Severity.HIGH,
                    weight=25,
                    description=(
                        "This suspicious investment offer was shared via Telegram or WhatsApp, "
                        "which are common channels for unregulated investment scams."
                    ),
                    evidence=[normalized_platform],
                )
            )

    scoring = score_indicators(indicators)
    summary = build_summary(
        scoring.risk_level,
        scoring.risk_score,
        scoring.indicators,
        subject="investment offer",
    )

    return AnalysisResponse(
        risk_score=scoring.risk_score,
        risk_level=scoring.risk_level,
        summary=summary,
        indicators=scoring.indicators,
        recommendations=scoring.recommendations,
        analysis_method=ANALYSIS_METHOD,
        score_breakdown=scoring.breakdown,
    )
