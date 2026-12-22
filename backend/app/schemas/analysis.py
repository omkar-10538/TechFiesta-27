"""Pydantic schemas for risk analysis endpoints."""

import ipaddress
import re
from enum import Enum
from typing import Literal
from urllib.parse import urlsplit

import phonenumbers
from pydantic import BaseModel, ConfigDict, Field, field_validator


class RiskLevel(str, Enum):
    """Overall risk classification tier."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Severity(str, Enum):
    """Severity of an individual detection indicator."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Indicator(BaseModel):
    """A single explainable risk indicator produced by a detector."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(..., description="Stable rule identifier.")
    category: str = Field(..., description="Risk category grouping used during scoring.")
    title: str = Field(..., description="Short plain-language title of the indicator.")
    severity: Severity = Field(..., description="Indicator severity tier.")
    weight: int = Field(..., ge=0, le=100, description="Contribution weight used by the scorer.")
    description: str = Field(..., description="Plain-language explanation of why this matters.")
    evidence: list[str] = Field(
        default_factory=list,
        description="Matched snippets or structural observations from the submitted content.",
    )
    language: str | None = Field(
        default=None,
        description="Language/script hint when relevant (e.g. en, hi, hinglish).",
    )


class ExtractedUrl(BaseModel):
    """Metadata extracted offline from a URL without visiting it."""

    model_config = ConfigDict(frozen=True)

    url: str = Field(..., description="URL string as extracted (never fetched).")
    defanged_url: str = Field(..., description="Non-clickable representation for safe display.")
    domain: str = Field(default="", description="Extracted registered/base domain.")
    flags: list[str] = Field(default_factory=list, description="Structural risk flags.")


class ExtractedPhone(BaseModel):
    """Metadata extracted offline from a phone number string."""

    model_config = ConfigDict(frozen=True)

    display: str = Field(..., description="Formatted or normalized phone number representation.")
    is_valid_format: bool = Field(
        default=False,
        description="Whether the string parses as a valid phone number format.",
    )
    region: str | None = Field(default=None, description="Inferred ISO region code if available.")
    flags: list[str] = Field(default_factory=list, description="Contextual flags.")


class ScoreBreakdown(BaseModel):
    """Transparent arithmetic behind the final risk score."""

    model_config = ConfigDict(frozen=True)

    base_score: int = Field(..., ge=0)
    combination_bonus: int = Field(..., ge=0)
    raw_total: int = Field(..., ge=0)
    final_score: int = Field(..., ge=0, le=100)
    distinct_categories: list[str] = Field(default_factory=list)


class UrlMetadata(BaseModel):
    """Offline structural breakdown of an analyzed URL (never fetched)."""

    model_config = ConfigDict(frozen=True)

    defanged_url: str = Field(..., description="Non-clickable representation for safe display.")
    scheme: str = Field(default="", description="URL scheme (http/https), empty if omitted.")
    hostname: str = Field(default="", description="Parsed hostname.")
    decoded_hostname: str | None = Field(
        default=None,
        description="Decoded Unicode form if the hostname uses punycode.",
    )
    registered_domain: str = Field(default="", description="Base registered domain.")
    subdomain: str = Field(default="", description="Subdomain portion if present.")
    port: int | None = Field(default=None, description="Explicit port number if present.")
    query_param_keys: list[str] = Field(
        default_factory=list,
        description="Names of query parameters (values omitted for privacy).",
    )
    flags: list[str] = Field(default_factory=list, description="Structural observation flags.")


_ALLOWED_URL_SCHEMES = {"http", "https"}
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")


class UrlAnalysisRequest(BaseModel):
    """Request payload for offline URL analysis."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="Website URL to analyze offline (never visited or fetched).",
    )

    @field_validator("url")
    @classmethod
    def validate_safe_url(cls, value: str) -> str:
        trimmed = value.strip() if value is not None else ""
        if not trimmed:
            raise ValueError("URL cannot be empty or whitespace only.")
        if _CONTROL_OR_SPACE_RE.search(trimmed):
            raise ValueError("URL cannot contain spaces or control characters.")

        scheme_match = _SCHEME_PREFIX_RE.match(trimmed)
        if scheme_match:
            scheme = scheme_match.group(1).lower()
            # Guard against host:port inputs like "example.com:8080" misread as scheme
            after_colon = trimmed[scheme_match.end():]
            is_host_port = after_colon.isdigit() or after_colon.startswith(tuple(f"{d}/" for d in "0123456789")) or bool(
                re.match(r"^\d+(?:[/?#]|$)", after_colon)
            )
            if not is_host_port and scheme not in _ALLOWED_URL_SCHEMES:
                raise ValueError("Only HTTP and HTTPS URLs are supported.")
            parse_target = f"http://{trimmed}" if is_host_port else trimmed
        else:
            parse_target = f"http://{trimmed}"

        # Normalize backslashes only for checking structural parseability
        try:
            parsed = urlsplit(parse_target.replace("\\", "/"))
            host = (parsed.hostname or "").rstrip(".")
            _ = parsed.port  # Validates numeric port range
        except ValueError as exc:
            raise ValueError("Please enter a valid URL.") from exc

        if not host:
            raise ValueError("URL must include a valid domain name or IP address.")

        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            pass

        if not is_ip and "." not in host and host.lower() != "localhost":
            raise ValueError("Please enter a complete URL with a domain (e.g., https://example.com).")

        return trimmed


class QrMetadata(BaseModel):
    """Metadata produced when decoding a QR image in memory."""

    model_config = ConfigDict(frozen=True)

    decoded_content: str = Field(..., description="Defanged or raw decoded QR payload text.")
    content_type: Literal["upi_uri", "url", "text"] = Field(
        ...,
        description="Detected payload type inside the decoded QR code.",
    )
    qr_format: str = Field(default="QR Code", description="Detected barcode/QR format.")
    image_format: str = Field(..., description="Validated image format (PNG or JPEG).")
    image_dimensions: str = Field(..., description="Image width x height in pixels.")
    multiple_codes_detected: bool = Field(
        default=False,
        description="Whether more than one QR code appeared in the uploaded image.",
    )


class UpiMetadata(BaseModel):
    """Parsed fields from a UPI payment URI or VPA (identity unverified)."""

    model_config = ConfigDict(frozen=True)

    uri_scheme: str = Field(..., description="e.g. upi://pay, upi://collect, or vpa_only.")
    payee_vpa: str | None = Field(default=None, description="Payee UPI ID (pa).")
    payee_name: str | None = Field(default=None, description="Declared payee name (pn).")
    amount: str | None = Field(default=None, description="Pre-filled amount (am).")
    currency: str | None = Field(default=None, description="Currency code (cu).")
    transaction_note: str | None = Field(default=None, description="Payment note (tn).")
    transaction_ref: str | None = Field(default=None, description="Transaction reference (tr).")
    merchant_code: str | None = Field(default=None, description="Merchant category code (mc).")
    mode: str | None = Field(default=None, description="UPI initiation mode if present.")
    is_valid_structure: bool = Field(
        default=False,
        description="Whether the URI contains the minimum valid payment fields.",
    )
    identity_note: str = Field(
        default=(
            "ScamShield cannot verify the actual identity or legitimacy of a UPI ID "
            "without an authoritative bank or NPCI lookup."
        ),
        description="Epistemic notice regarding VPA identity verification.",
    )


_BARE_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,256}@[a-zA-Z0-9.-]{2,64}$")


class UpiAnalysisRequest(BaseModel):
    """Request payload for direct UPI payment URI or VPA analysis."""

    model_config = ConfigDict(extra="forbid")

    uri: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="UPI payment URI (e.g. upi://pay?pa=...) or bare UPI ID.",
    )

    @field_validator("uri")
    @classmethod
    def validate_upi_input(cls, value: str) -> str:
        trimmed = value.strip() if value is not None else ""
        if not trimmed:
            raise ValueError("UPI URI cannot be empty or whitespace only.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in trimmed):
            raise ValueError("UPI URI cannot contain control characters.")
        if trimmed.lower().startswith("upi://"):
            return trimmed
        if _BARE_VPA_RE.match(trimmed):
            return trimmed
        raise ValueError(
            "Please enter a valid UPI URI starting with 'upi://' or a UPI ID like 'name@bank'."
        )


class PhoneMetadata(BaseModel):
    """Offline parsed metadata for a phone number (caller identity/reputation unverified)."""

    model_config = ConfigDict(frozen=True)

    raw_input: str = Field(..., description="Trimmed phone number string submitted by the user.")
    e164: str | None = Field(default=None, description="E.164 formatted number if parseable.")
    international_format: str | None = Field(
        default=None,
        description="International formatted number if parseable.",
    )
    national_format: str | None = Field(
        default=None,
        description="National formatted number if parseable.",
    )
    is_valid_number: bool = Field(
        default=False,
        description="Whether the number matches a valid numbering plan.",
    )
    is_possible_number: bool = Field(
        default=False,
        description="Whether the number has a plausible length/prefix.",
    )
    country_code: int | None = Field(
        default=None,
        description="Numeric ITU country calling code (e.g. 91).",
    )
    region_code: str | None = Field(
        default=None,
        description="ISO 3166-1 alpha-2 region code (e.g. IN, US).",
    )
    country_or_region: str | None = Field(
        default=None,
        description="Offline geographic country or region description.",
    )
    number_type: str = Field(
        default="UNKNOWN",
        description="Identified number type (e.g. MOBILE, FIXED_LINE, TOLL_FREE, VOIP).",
    )
    carrier_name: str | None = Field(
        default=None,
        description="Original carrier hint from numbering metadata if available.",
    )
    is_indian_number: bool = Field(
        default=False,
        description="Whether the number belongs to India (IN / +91).",
    )
    is_international: bool = Field(
        default=False,
        description="Whether the number belongs to a country outside India.",
    )
    identity_note: str = Field(
        default=(
            "ScamShield cannot verify caller identity or confirm whether a number is a known "
            "scammer without an authoritative reputation source. An unfamiliar number alone "
            "does not indicate fraud."
        ),
        description="Epistemic notice regarding caller identity and number reputation.",
    )


class PhoneAnalysisRequest(BaseModel):
    """Request payload for offline phone number and caller-behaviour analysis."""

    model_config = ConfigDict(extra="forbid")

    phone_number: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Phone number to validate and inspect offline.",
    )
    country_code: str | None = Field(
        default="IN",
        max_length=10,
        description="Optional ISO region code (e.g. IN, US) or calling code (e.g. +91).",
    )
    caller_description: str = Field(
        default="",
        max_length=5000,
        description="Optional description of what the caller said or requested.",
    )

    @field_validator("phone_number")
    @classmethod
    def validate_phone_number(cls, value: str) -> str:
        trimmed = value.strip() if value is not None else ""
        if not trimmed:
            raise ValueError("Phone number cannot be empty or whitespace only.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in trimmed):
            raise ValueError("Phone number cannot contain control characters.")
        return trimmed

    @field_validator("country_code")
    @classmethod
    def validate_country_code(cls, value: str | None) -> str:
        if value is None or not value.strip():
            return "IN"
        cleaned = value.strip()
        if cleaned.startswith("+") or cleaned.isdigit():
            digits = cleaned.lstrip("+")
            if not digits.isdigit():
                raise ValueError(
                    "Please enter a valid 2-letter country code (e.g. IN, US) or calling code (e.g. +91)."
                )
            region = phonenumbers.region_code_for_country_code(int(digits))
            if not region or region == "ZZ":
                raise ValueError("Unsupported numeric country calling code.")
            return region
        upper = cleaned.upper()
        if upper not in phonenumbers.SUPPORTED_REGIONS:
            raise ValueError(
                "Please enter a valid 2-letter country code (e.g. IN, US) or calling code (e.g. +91)."
            )
        return upper

    @field_validator("caller_description")
    @classmethod
    def validate_caller_description(cls, value: str | None) -> str:
        if value is None:
            return ""
        if any((ord(ch) < 32 and ch not in ("\n", "\r", "\t")) or ord(ch) == 127 for ch in value):
            raise ValueError("Caller description contains invalid control characters.")
        return value.strip()


class InvestmentAnalysisRequest(BaseModel):
    """Request payload for offline investment scam analysis."""

    model_config = ConfigDict(extra="forbid")

    investment_offer: str = Field(
        ...,
        min_length=1,
        max_length=5000,
        description="Investment pitch, offer, or message text to analyze.",
    )
    platform: str | None = Field(
        default=None,
        max_length=120,
        description="Optional platform or channel (e.g. Telegram, WhatsApp, Instagram).",
    )
    claimed_company: str | None = Field(
        default=None,
        max_length=200,
        description="Optional company, broker, or advisor name claimed in the offer.",
    )

    @field_validator("investment_offer")
    @classmethod
    def validate_investment_offer(cls, value: str) -> str:
        trimmed = value.strip() if value is not None else ""
        if not trimmed:
            raise ValueError("Investment offer cannot be empty or whitespace only.")
        if any((ord(ch) < 32 and ch not in ("\n", "\r", "\t")) or ord(ch) == 127 for ch in trimmed):
            raise ValueError("Investment offer contains invalid control characters.")
        return trimmed

    @field_validator("platform", "claimed_company")
    @classmethod
    def validate_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        trimmed = value.strip()
        if not trimmed:
            return None
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in trimmed):
            raise ValueError("Optional field contains invalid control characters.")
        return trimmed


class MessageAnalysisRequest(BaseModel):
    """Request payload for SMS/WhatsApp message analysis."""

    model_config = ConfigDict(extra="forbid")

    message: str = Field(
        ...,
        min_length=1,
        max_length=5000,
        description="SMS, WhatsApp, or text message content to analyze.",
    )
    channel: Literal["sms", "whatsapp", "other"] | None = Field(
        default=None,
        description="Optional message source hint.",
    )

    @field_validator("message")
    @classmethod
    def reject_blank_message(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Message cannot be empty or whitespace only.")
        return value


class AiIndicatorExplanation(BaseModel):
    """Gemini AI explanation grounded to a verified deterministic indicator ID."""

    model_config = ConfigDict(frozen=True)

    indicator_id: str = Field(..., description="Verified deterministic indicator ID.")
    why_suspicious: str = Field(
        ...,
        description="Plain-language explanation of why this indicator matters.",
    )


class AiExplanation(BaseModel):
    """Structured AI explanation layer separated from deterministic findings."""

    model_config = ConfigDict(frozen=True)

    status: Literal["available", "unavailable"] = Field(
        ...,
        description="Whether Gemini AI explanation was generated or fell back.",
    )
    model: str | None = Field(
        default=None,
        description="Configured Gemini model identifier when available.",
    )
    summary_explanation: str = Field(
        default="",
        description="Simple-language explanation understandable to ordinary users.",
    )
    indicator_explanations: list[AiIndicatorExplanation] = Field(
        default_factory=list,
        description="Explanations strictly grounded to verified deterministic indicator IDs.",
    )
    contextual_observations: list[str] = Field(
        default_factory=list,
        description="AI-generated contextual observations (not verified facts).",
    )
    recommended_actions: list[str] = Field(
        default_factory=list,
        description="Practical safety recommendations.",
    )
    uncertainty_and_limitations: str = Field(
        default="",
        description="Statement of uncertainty and verification limitations.",
    )
    unavailable_reason: str | None = Field(
        default=None,
        description="User-safe fallback message when Gemini AI is unavailable.",
    )
    privacy_notice: str = Field(
        default=(
            "Only minimized, non-sensitive analysis findings and metadata are sent to "
            "Google's Gemini API when enabled; raw personal phone numbers and secrets are omitted."
        ),
        description="Privacy notice regarding Gemini API processing.",
    )


class AnalysisResponse(BaseModel):
    """Standardised response returned by ScamShield analysis endpoints."""

    risk_score: int = Field(..., ge=0, le=100, description="Risk score between 0 and 100.")
    risk_level: RiskLevel = Field(..., description="LOW, MEDIUM, HIGH, or CRITICAL.")
    summary: str = Field(..., description="Plain-language summary of the findings.")
    indicators: list[Indicator] = Field(
        default_factory=list,
        description="Detected suspicious indicators with supporting evidence.",
    )
    recommendations: list[str] = Field(
        default_factory=list,
        description="Practical recommended actions for the user.",
    )
    analysis_method: str = Field(
        ...,
        description="Method used to produce this assessment (e.g. deterministic_rules).",
    )
    extracted_urls: list[ExtractedUrl] = Field(default_factory=list)
    extracted_phone_numbers: list[ExtractedPhone] = Field(default_factory=list)
    url_metadata: UrlMetadata | None = None
    qr_metadata: QrMetadata | None = None
    upi_metadata: UpiMetadata | None = None
    phone_metadata: PhoneMetadata | None = None
    score_breakdown: ScoreBreakdown | None = None
    ai_explanation: AiExplanation | None = None
    disclaimer: str = Field(
        default=(
            "This assessment highlights automated risk indicators and is not confirmed "
            "proof of fraud. Always verify requests through official channels."
        ),
        description="Epistemic safety framing disclaimer.",
    )


class HealthResponse(BaseModel):
    """Health-check response payload."""

    status: Literal["ok"] = "ok"
    service: str
    version: str
    modules: dict[str, str]
