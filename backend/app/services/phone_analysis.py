"""Deterministic, offline phone number and caller-behaviour analysis module.

Uses the ``phonenumbers`` library for Indian and international number format
validation, region identification, and number-type classification, paired with
rule-based caller-behaviour analysis.

Epistemic & privacy guarantees:
- Never flags unfamiliar numbers as fraudulent solely because they are unfamiliar.
- Never claims a number is a known scammer without an authoritative reputation source.
- Processes inputs strictly in memory and never logs raw phone numbers or descriptions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder

from app.schemas.analysis import (
    AnalysisResponse,
    ExtractedPhone,
    Indicator,
    PhoneMetadata,
    Severity,
)
from app.services.scoring import build_summary, score_indicators

ANALYSIS_METHOD = "deterministic_rules"

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_WS_RE = re.compile(r"\s+")

_NUMBER_TYPE_LABELS: dict[int, str] = {
    PhoneNumberType.FIXED_LINE: "FIXED_LINE",
    PhoneNumberType.MOBILE: "MOBILE",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
    PhoneNumberType.TOLL_FREE: "TOLL_FREE",
    PhoneNumberType.PREMIUM_RATE: "PREMIUM_RATE",
    PhoneNumberType.SHARED_COST: "SHARED_COST",
    PhoneNumberType.VOIP: "VOIP",
    PhoneNumberType.PERSONAL_NUMBER: "PERSONAL_NUMBER",
    PhoneNumberType.PAGER: "PAGER",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.VOICEMAIL: "VOICEMAIL",
    PhoneNumberType.UNKNOWN: "UNKNOWN",
}

_SAFETY_NEGATION_RE = re.compile(
    r"(?i)("
    r"never\s+(?:share|disclose|give|tell|reveal|send)|"
    r"do\s+not\s+(?:share|disclose|give|tell|reveal|send)|"
    r"don['’]t\s+(?:share|disclose|give|tell|reveal|send)|"
    r"(?:bank|we|rbi|npci|officials?)\s+(?:never|will\s+never|do\s+not|does\s+not)\s+(?:ask|call|request)|"
    r"reminded\s+(?:me|us)\s+not\s+to\s+share"
    r")"
)


@dataclass(frozen=True)
class _BehaviourRule:
    id: str
    category: str
    title: str
    severity: Severity
    weight: int
    description: str
    pattern: re.Pattern[str]
    respect_safety_negation: bool = False


_BEHAVIOUR_RULES: tuple[_BehaviourRule, ...] = (
    _BehaviourRule(
        id="phone_otp_pin_request",
        category="sensitive_data",
        title="Request for OTP, PIN, or credentials",
        severity=Severity.CRITICAL,
        weight=40,
        description=(
            "The caller asked for a one-time password (OTP), PIN, CVV, password, or "
            "confidential card/identity details. Legitimate banks and support teams never "
            "ask for these over a phone call."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"otp|one[- ]time[- ]password|upi\s*pin|atm\s*pin|m-?pin|cvv|"
            r"net\s*banking\s*password|login\s*password|card\s*(?:pin|number|details)|"
            r"verification\s*code|secret\s*code|passcode"
            r")\b"
        ),
        respect_safety_negation=True,
    ),
    _BehaviourRule(
        id="phone_remote_access",
        category="remote_access",
        title="Request to install remote-access or screen-sharing app",
        severity=Severity.CRITICAL,
        weight=40,
        description=(
            "The caller asked to install or use a remote-access or screen-sharing app. "
            "Scammers use these tools to view OTPs and take over banking apps."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|airdroid|"
            r"screen\s*shar(?:e|ing)|remote\s*(?:access|control|desktop|support\s*app)"
            r")\b"
        ),
    ),
    _BehaviourRule(
        id="phone_impersonation",
        category="impersonation",
        title="Possible bank, customer-care, or authority impersonation",
        severity=Severity.HIGH,
        weight=30,
        description=(
            "The caller claimed to represent a bank, payment app, customer-care desk, or "
            "government/telecom authority. Unsolicited calls claiming official status should "
            "always be verified via official numbers."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:claiming|pretending|calling|called|posed|impersonat\w*)\s+(?:to\s+be|from|as)\s+"
            r"(?:a\s+|an\s+|the\s+)?(?:bank|customer\s*(?:care|support|service)|support|helpdesk|"
            r"sbi|hdfc|icici|axis|kotak|pnb|paytm|phonepe|gpay|google\s*pay|rbi|npci|"
            r"police|cbi|cyber\s*(?:cell|crime)|customs|trai|telecom|income\s*tax|electricity\s*board|courier|fedex|dhl)"
            r"|"
            r"(?:bank|customer\s*(?:care|support|service)|fraud\s*department|kyc\s*(?:team|department)|"
            r"rbi|npci|cyber\s*cell|customs|trai)\s+(?:executive|officer|agent|representative|staff|support)"
            r")\b"
        ),
    ),
    _BehaviourRule(
        id="phone_account_threat",
        category="kyc_account_threat",
        title="Threat of account, card, or SIM blocking",
        severity=Severity.HIGH,
        weight=30,
        description=(
            "The caller threatened that your bank account, card, UPI, SIM, or utility "
            "connection will be blocked, suspended, or deactivated unless you act immediately."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:account|card|upi|wallet|sim|number|connection|electricity)\s+"
            r"(?:will\s+be|is\s+being|has\s+been|about\s+to\s+be|to\s+be)?\s*"
            r"(?:block(?:ed)?|suspend(?:ed)?|deactivat(?:ed)?|frozen|freeze|clos(?:ed)?|terminat(?:ed)?|disconnect(?:ed)?)"
            r"|"
            r"(?:avoid|prevent)\s+(?:account\s+)?(?:blocking|suspension|deactivation)"
            r"|"
            r"kyc\s*(?:expired|pending|incomplete|suspended|update\s*required|re-?verification)"
            r")\b"
        ),
    ),
    _BehaviourRule(
        id="phone_legal_threat",
        category="legal_threat",
        title="Coercive legal, police, or 'digital arrest' threat",
        severity=Severity.HIGH,
        weight=35,
        description=(
            "The caller used threats of arrest, police action, customs seizure, or legal "
            "warrants. Official agencies do not conduct 'digital arrests' or demand money "
            "over phone or video calls."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"digital\s*arrest|arrest\s*warrant|money\s*laundering|"
            r"illegal\s*parcel|drugs?\s*parcel|customs\s*(?:seiz\w*|clearance|hold)|"
            r"fir\s*(?:filed|registered)|court\s*summons|legal\s*action\s*(?:unless|immediately)"
            r")\b"
        ),
    ),
    _BehaviourRule(
        id="phone_payment_advance_fee",
        category="payment_request",
        title="Request for payment, transfer, or advance fee",
        severity=Severity.HIGH,
        weight=30,
        description=(
            "The caller requested a money transfer, advance fee, deposit, or UPI collect "
            "approval. Paying upfront fees or approving collect requests is a common fraud pattern."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:pay|send|transfer|deposit)\s+(?:₹|rs\.?|inr|\d+|money|amount|fee|charge)|"
            r"(?:processing|registration|verification|clearance|security|gst|tax)\s*(?:fee|charge|deposit)|"
            r"advance\s*(?:fee|payment|deposit)|"
            r"(?:approve|accept)\s+(?:the\s+)?(?:upi\s*)?(?:collect\s*)?request|"
            r"scan\s+(?:the\s+)?qr\s*(?:code)?\s*(?:to\s+(?:pay|receive|claim))?"
            r")\b"
        ),
    ),
    _BehaviourRule(
        id="phone_refund_lure",
        category="payment_request",
        title="Refund, cashback, or prize-claim lure",
        severity=Severity.HIGH,
        weight=25,
        description=(
            "The caller offered an unexpected refund, cashback, or prize. Scammers often "
            "claim you must enter a PIN, scan a QR code, or pay a small fee to receive funds."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"(?:claim|receive|credit|get)\s+(?:your\s+|a\s+)?(?:pending\s+)?(?:refund|cashback|prize|lottery|reward)|"
            r"refund\s*(?:scam|verification|link|code|pin)|"
            r"won\s+(?:a\s+)?(?:lottery|prize|lucky\s*draw|cashback)"
            r")\b"
        ),
    ),
    _BehaviourRule(
        id="phone_urgency_pressure",
        category="urgency_pressure",
        title="High-urgency or time-pressure tactics",
        severity=Severity.MEDIUM,
        weight=20,
        description=(
            "The caller pressured you to act immediately or within minutes. Creating artificial "
            "urgency is a common tactic to prevent independent verification."
        ),
        pattern=re.compile(
            r"(?i)\b(?:"
            r"immediately|right\s*now|urgent(?:ly)?|within\s+\d+\s*(?:min(?:ute)?s?|hours?)|"
            r"today\s*only|before\s*(?:midnight|tonight|\d+\s*(?:am|pm))|"
            r"do\s*not\s*(?:disconnect|hang\s*up|tell\s*anyone)|"
            r"last\s*(?:chance|warning)"
            r")\b"
        ),
    ),
)


def _normalize_text(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    return _WS_RE.sub(" ", cleaned).strip()


def _resolve_default_region(country_code: str | None) -> str:
    if not country_code or not country_code.strip():
        return "IN"
    cleaned = country_code.strip()
    if cleaned.startswith("+") or cleaned.isdigit():
        digits = cleaned.lstrip("+")
        if digits.isdigit():
            region = phonenumbers.region_code_for_country_code(int(digits))
            if region and region != "ZZ":
                return region
        return "IN"
    upper = cleaned.upper()
    return upper if upper in phonenumbers.SUPPORTED_REGIONS else "IN"


def _parse_phone_metadata(
    raw_phone: str,
    default_region: str,
) -> tuple[PhoneMetadata, list[Indicator], ExtractedPhone]:
    """Parse phone number offline via ``phonenumbers`` and build metadata + format indicators."""
    trimmed = _normalize_text(raw_phone)
    indicators: list[Indicator] = []
    flags: list[str] = []

    parse_region: str | None = None if trimmed.startswith("+") else default_region
    parsed: phonenumbers.PhoneNumber | None = None
    try:
        parsed = phonenumbers.parse(trimmed, parse_region)
    except phonenumbers.NumberParseException:
        if parse_region is None:
            try:
                parsed = phonenumbers.parse(trimmed, default_region)
            except phonenumbers.NumberParseException:
                parsed = None

    if parsed is None:
        flags.append("invalid_number_format")
        indicators.append(
            Indicator(
                id="phone_invalid_format",
                category="phone_format",
                title="Invalid or unrecognized phone number format",
                severity=Severity.LOW,
                weight=15,
                description=(
                    "The submitted value could not be parsed as a valid phone number. "
                    "This may be a typo, a short code, or a spoofed/masked caller ID."
                ),
                evidence=[trimmed],
            )
        )
        metadata = PhoneMetadata(
            raw_input=trimmed,
            is_valid_number=False,
            is_possible_number=False,
            number_type="UNKNOWN",
            is_indian_number=(default_region == "IN"),
            is_international=(default_region != "IN"),
        )
        extracted = ExtractedPhone(
            display=trimmed,
            is_valid_format=False,
            region=None,
            flags=flags,
        )
        return metadata, indicators, extracted

    is_valid = phonenumbers.is_valid_number(parsed)
    is_possible = phonenumbers.is_possible_number(parsed)
    region_code = phonenumbers.region_code_for_number(parsed)
    calling_code = parsed.country_code
    num_type_code = phonenumbers.number_type(parsed)
    number_type_label = _NUMBER_TYPE_LABELS.get(num_type_code, "UNKNOWN")

    e164 = (
        phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        if is_possible
        else None
    )
    intl_fmt = (
        phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        if is_possible
        else None
    )
    nat_fmt = (
        phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
        if is_possible
        else None
    )

    country_or_region = geocoder.description_for_number(parsed, "en") or None
    carrier_name = carrier.name_for_number(parsed, "en") or None

    is_indian = (region_code == "IN") or (calling_code == 91 and region_code in (None, "IN"))
    is_international = bool(
        (region_code is not None and region_code != "IN")
        or (calling_code is not None and calling_code != 91)
    )

    if not is_valid:
        flags.append("invalid_indian_format" if is_indian else "invalid_number_format")
        indicators.append(
            Indicator(
                id="phone_invalid_format",
                category="phone_format",
                title=(
                    "Invalid Indian phone number format"
                    if is_indian
                    else "Invalid phone number format"
                ),
                severity=Severity.LOW,
                weight=15,
                description=(
                    "The number does not match a valid numbering plan for its country/region. "
                    "Verify the digits carefully, as malformed caller IDs can also indicate spoofing."
                ),
                evidence=[intl_fmt or trimmed],
            )
        )
    else:
        if is_international:
            flags.append("international_number")
            region_label = country_or_region or region_code or f"+{calling_code}"
            indicators.append(
                Indicator(
                    id="phone_international_number",
                    category="phone_type",
                    title="International phone number",
                    severity=Severity.LOW,
                    weight=10,
                    description=(
                        f"This number is registered outside India ({region_label}). "
                        "An international number alone is not proof of fraud, but verify "
                        "if you were not expecting an international call."
                    ),
                    evidence=[intl_fmt or e164 or trimmed],
                )
            )

        if num_type_code == PhoneNumberType.PREMIUM_RATE:
            flags.append("premium_rate_number")
            indicators.append(
                Indicator(
                    id="phone_premium_rate",
                    category="phone_type",
                    title="Premium-rate number type",
                    severity=Severity.MEDIUM,
                    weight=25,
                    description=(
                        "Premium-rate numbers can incur high per-minute charges. "
                        "Avoid calling back unless you have verified the service."
                    ),
                    evidence=[intl_fmt or trimmed],
                )
            )
        elif num_type_code == PhoneNumberType.VOIP:
            flags.append("voip_number")
            indicators.append(
                Indicator(
                    id="phone_voip_number",
                    category="phone_type",
                    title="VoIP number type",
                    severity=Severity.LOW,
                    weight=10,
                    description=(
                        "This number is classified as VoIP. Both legitimate internet-based "
                        "businesses and callers masking their location can use VoIP numbers."
                    ),
                    evidence=[intl_fmt or trimmed],
                )
            )

    display_value = intl_fmt or e164 or trimmed
    metadata = PhoneMetadata(
        raw_input=trimmed,
        e164=e164,
        international_format=intl_fmt,
        national_format=nat_fmt,
        is_valid_number=is_valid,
        is_possible_number=is_possible,
        country_code=calling_code,
        region_code=region_code,
        country_or_region=country_or_region,
        number_type=number_type_label,
        carrier_name=carrier_name,
        is_indian_number=is_indian,
        is_international=is_international,
    )
    extracted = ExtractedPhone(
        display=display_value,
        is_valid_format=is_valid,
        region=region_code,
        flags=flags,
    )
    return metadata, indicators, extracted


def _analyze_caller_behaviour(caller_description: str) -> list[Indicator]:
    """Detect social-engineering and scam behaviour patterns in caller descriptions."""
    normalized = _normalize_text(caller_description)
    if not normalized:
        return []

    has_safety_negation = bool(_SAFETY_NEGATION_RE.search(normalized))
    indicators: list[Indicator] = []

    for rule in _BEHAVIOUR_RULES:
        if rule.respect_safety_negation and has_safety_negation:
            continue
        matches = [m.group(0).strip() for m in rule.pattern.finditer(normalized)]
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

    return indicators


def analyze_phone(
    phone_number: str,
    country_code: str | None = "IN",
    caller_description: str = "",
) -> AnalysisResponse:
    """Analyze a phone number and optional caller description offline."""
    default_region = _resolve_default_region(country_code)
    phone_metadata, format_indicators, extracted_phone = _parse_phone_metadata(
        phone_number,
        default_region,
    )
    behaviour_indicators = _analyze_caller_behaviour(caller_description)

    all_indicators = [*format_indicators, *behaviour_indicators]
    scoring = score_indicators(all_indicators)
    summary = build_summary(
        scoring.risk_level,
        scoring.risk_score,
        scoring.indicators,
        subject="phone call",
    )

    return AnalysisResponse(
        risk_score=scoring.risk_score,
        risk_level=scoring.risk_level,
        summary=summary,
        indicators=scoring.indicators,
        recommendations=scoring.recommendations,
        analysis_method=ANALYSIS_METHOD,
        extracted_phone_numbers=[extracted_phone],
        phone_metadata=phone_metadata,
        score_breakdown=scoring.breakdown,
    )
