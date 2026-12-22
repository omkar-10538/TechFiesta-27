"""Deterministic QR image decoding and UPI payment URI analysis module.

Processes uploaded PNG/JPEG images strictly in memory using zxing-cpp + Pillow.
Never stores uploaded images on disk, never executes or opens decoded URLs,
and never claims to verify the real-world owner identity of a UPI ID.
"""

from __future__ import annotations

import io
import re
from decimal import Decimal, InvalidOperation
from urllib.parse import parse_qsl, urlsplit

import zxingcpp
from PIL import Image, UnidentifiedImageError

from app.schemas.analysis import (
    AnalysisResponse,
    Indicator,
    QrMetadata,
    Severity,
    UpiMetadata,
)
from app.services.message_analysis import analyze_message
from app.services.scoring import build_summary, score_indicators
from app.services.url_analysis import analyze_url

ANALYSIS_METHOD = "deterministic_rules"

MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_QR_PIXELS = 16_000_000  # 16 MP decompression-bomb safeguard
ALLOWED_IMAGE_FORMATS = {"PNG", "JPEG"}

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"

_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64}(?:\.[a-zA-Z0-9]{2,32})?$")
_BARE_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,256}@[a-zA-Z0-9.-]{2,64}$")

# Scam-lure terms in UPI payment context (refund/cashback/prize/KYC traps).
_UPI_LURE_RE = re.compile(
    r"(?i)\b("
    r"refund|cashback|cash\s*back|reward|rewards|prize|lottery|kbc|lucky\s*draw|"
    r"kyc|re[\s-]?kyc|unblock|unlock|verify|verification|reactivat\w*|"
    r"claim|winner|jackpot|customs?|challan|fine|penalty|arrest|bail|"
    r"customer\s*care|helpdesk|helpline|support\s*desk|olx|army\s*officer|"
    r"processing\s*fee|release\s*fee|registration\s*fee|advance\s*fee|tax\s*deposit"
    r")\b"
)

_UPI_PIN_INSTRUCTION_RE = re.compile(
    r"(?i)("
    r"\b(?:enter|put|type|confirm|approve)\b[^.!?\n]{0,30}\b(?:pin|mpin|otp|request|collect|qr)\b"
    r"|"
    r"\b(?:scan|pay)\s+to\s+(?:receive|get|claim|refund|unlock)\b"
    r"|"
    r"\b(?:urgent(?:ly)?|immediately|last\s+chance|expire[sd]?|within\s+\d+\s*(?:min|hr|hour))\b"
    r")"
)

_IMPERSONATED_ORG_RE = re.compile(
    r"(?i)\b("
    r"sbi|state\s+bank|hdfc|icici|axis\s+bank|kotak|pnb|bank\s+of\s+baroda|"
    r"rbi|reserve\s+bank|sebi|npci|uidai|aadhaar|income\s+tax|epfo|lic|"
    r"paytm|phonepe|google\s+pay|gpay|amazon|flipkart|irctc|india\s+post|"
    r"police|cbi|cyber\s*cell|court|electricity\s+board|bescom|msedcl|"
    r"official\s+bank|customer\s+care|bank\s+support"
    r")\b"
)

_GENERIC_NAME_STOPWORDS = {
    "the",
    "and",
    "pvt",
    "ltd",
    "llp",
    "official",
    "india",
    "bank",
    "services",
    "service",
    "online",
    "payments",
    "payment",
    "store",
    "shop",
    "traders",
    "enterprises",
}


class QrProcessingError(Exception):
    """Domain error raised when a QR upload cannot be validated or decoded."""

    def __init__(self, message: str, status_code: int = 422, code: str = "qr_error") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def _defang_if_url(text: str) -> str:
    if re.match(r"(?i)^https?://", text.strip()):
        defanged = re.sub(r"(?i)^http", "hxxp", text.strip(), count=1)
        return defanged.replace(".", "[.]")
    return text


def _has_allowed_magic(data: bytes) -> bool:
    return data.startswith(_PNG_MAGIC) or data.startswith(_JPEG_MAGIC)


def _detect_qr_content_type(content: str) -> str:
    stripped = content.strip()
    if stripped.lower().startswith("upi://"):
        return "upi_uri"
    if re.match(r"(?i)^https?://", stripped):
        return "url"
    return "text"


def _tokens(value: str) -> set[str]:
    return {
        tok
        for tok in re.split(r"[^a-z0-9]+", value.lower())
        if len(tok) >= 3 and tok not in _GENERIC_NAME_STOPWORDS
    }


def _name_and_vpa_mismatch(payee_name: str, payee_vpa: str) -> bool:
    """Flag obvious mismatch only when payee name resembles an org/brand claim."""
    local_part = payee_vpa.split("@", 1)[0]
    if not _IMPERSONATED_ORG_RE.search(payee_name):
        return False
    name_tokens = _tokens(payee_name)
    vpa_tokens = _tokens(local_part)
    if not name_tokens or not vpa_tokens:
        return False
    # Check token or substring overlap (e.g. "hdfc" in "hdfcbank01")
    for nt in name_tokens:
        for vt in vpa_tokens:
            if nt in vt or vt in nt:
                return False
    return True


def analyze_upi(raw_uri: str) -> AnalysisResponse:
    """Analyze a UPI payment URI or bare VPA using deterministic offline rules."""
    trimmed = raw_uri.strip()
    indicators: list[Indicator] = []

    # Handle bare VPA input honestly without overclaiming
    if not trimmed.lower().startswith("upi://") and _BARE_VPA_RE.match(trimmed):
        vpa_valid = bool(_VPA_RE.match(trimmed))
        if not vpa_valid:
            indicators.append(
                Indicator(
                    id="upi_malformed_vpa",
                    category="upi_structure",
                    title="Malformed UPI ID format",
                    severity=Severity.HIGH,
                    weight=26,
                    description=(
                        "The UPI ID does not follow the standard format (name@handle)."
                    ),
                    evidence=[f"UPI ID: {trimmed}"],
                )
            )
        else:
            lure_matches = sorted({m.group(0) for m in _UPI_LURE_RE.finditer(trimmed)})
            if lure_matches:
                indicators.append(
                    Indicator(
                        id="upi_refund_or_prize_lure",
                        category="upi_context",
                        title="Suspicious refund, prize, or support term in UPI ID",
                        severity=Severity.HIGH,
                        weight=28,
                        description=(
                            "The UPI ID contains words frequently used in refund, KYC, prize, "
                            "or fake customer-care scams. Confirm the recipient independently."
                        ),
                        evidence=[f"Terms: {', '.join(lure_matches[:4])}"],
                    )
                )

        scoring = score_indicators(indicators)
        summary = build_summary(
            risk_level=scoring.risk_level,
            risk_score=scoring.risk_score,
            indicators=scoring.indicators,
            subject="UPI ID",
        )
        if not scoring.indicators:
            summary = (
                "No suspicious keywords or formatting issues were found in this UPI ID. "
                "ScamShield cannot verify who owns a UPI ID—confirm the registered recipient "
                "name in your UPI app before approving any payment."
            )

        return AnalysisResponse(
            risk_score=scoring.risk_score,
            risk_level=scoring.risk_level,
            summary=summary,
            indicators=scoring.indicators,
            recommendations=scoring.recommendations,
            analysis_method=ANALYSIS_METHOD,
            upi_metadata=UpiMetadata(
                uri_scheme="vpa_only",
                payee_vpa=trimmed,
                is_valid_structure=vpa_valid,
            ),
            score_breakdown=scoring.breakdown,
        )

    parsed = urlsplit(trimmed)
    host_action = (parsed.netloc or "").lower()
    uri_scheme = f"upi://{host_action}" if host_action else "upi://"

    if host_action in ("collect", "mandate"):
        indicators.append(
            Indicator(
                id="upi_collect_or_mandate_uri",
                category="upi_context",
                title=f"UPI {host_action.upper()} request detected",
                severity=Severity.HIGH,
                weight=28,
                description=(
                    f"This URI uses 'upi://{host_action}' rather than a standard payment ('upi://pay'). "
                    "Collect requests and mandates authorize money to leave your account or create "
                    "recurring debits—never approve them to receive money or refunds."
                ),
                evidence=[f"Scheme: {uri_scheme}"],
            )
        )
    elif host_action != "pay":
        indicators.append(
            Indicator(
                id="upi_unrecognized_action",
                category="upi_structure",
                title="Unusual or malformed UPI URI action",
                severity=Severity.MEDIUM,
                weight=20,
                description=(
                    f"Expected 'upi://pay' for a standard payment URI, but received '{uri_scheme}'."
                ),
                evidence=[f"Scheme: {uri_scheme}"],
            )
        )

    raw_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    param_counts: dict[str, int] = {}
    params: dict[str, str] = {}
    for key, val in raw_pairs:
        k_lower = key.lower().strip()
        if not k_lower:
            continue
        param_counts[k_lower] = param_counts.get(k_lower, 0) + 1
        if k_lower not in params:
            params[k_lower] = val.strip()

    duplicate_critical = sorted(
        k for k in ("pa", "am", "cu") if param_counts.get(k, 0) > 1
    )
    if duplicate_critical:
        indicators.append(
            Indicator(
                id="upi_duplicate_params",
                category="upi_structure",
                title="Duplicate payment parameters in UPI URI",
                severity=Severity.MEDIUM,
                weight=18,
                description=(
                    "Repeating critical fields like payee or amount can cause different UPI apps "
                    "to interpret the payment differently."
                ),
                evidence=[f"Duplicate keys: {', '.join(duplicate_critical)}"],
            )
        )

    payee_vpa = params.get("pa") or None
    payee_name = params.get("pn") or None
    amount_str = params.get("am") or None
    currency = params.get("cu") or None
    note = params.get("tn") or None
    tx_ref = params.get("tr") or None
    merchant_code = params.get("mc") or None
    mode = params.get("mode") or None
    embedded_url = params.get("url") or None

    is_valid_structure = True

    # Payee VPA validation
    if not payee_vpa:
        is_valid_structure = False
        indicators.append(
            Indicator(
                id="upi_missing_payee",
                category="upi_structure",
                title="Missing payee UPI ID",
                severity=Severity.HIGH,
                weight=28,
                description=(
                    "This payment URI does not include a recipient UPI ID ('pa'). "
                    "Avoid scanning or opening incomplete payment links."
                ),
                evidence=["Missing 'pa' parameter"],
            )
        )
    elif not _VPA_RE.match(payee_vpa):
        is_valid_structure = False
        indicators.append(
            Indicator(
                id="upi_malformed_vpa",
                category="upi_structure",
                title="Invalid or malformed payee UPI ID",
                severity=Severity.HIGH,
                weight=26,
                description=(
                    "The payee UPI ID ('pa') does not follow the standard 'name@handle' format."
                ),
                evidence=[f"pa={payee_vpa}"],
            )
        )

    # Payee name presence
    if payee_vpa and not payee_name:
        indicators.append(
            Indicator(
                id="upi_missing_payee_name",
                category="upi_structure",
                title="Payee display name not provided",
                severity=Severity.LOW,
                weight=8,
                description=(
                    "The payment link omits a payee name ('pn'). Without a declared name, "
                    "pay extra attention to the verified recipient name shown inside your UPI app."
                ),
                evidence=["Missing 'pn' parameter"],
            )
        )

    # Currency validation
    if currency and currency.upper() != "INR":
        is_valid_structure = False
        indicators.append(
            Indicator(
                id="upi_invalid_currency",
                category="upi_structure",
                title="Non-INR currency in UPI URI",
                severity=Severity.MEDIUM,
                weight=16,
                description=(
                    f"Standard Indian UPI payments use 'INR', but this URI specifies '{currency}'."
                ),
                evidence=[f"cu={currency}"],
            )
        )
    elif amount_str and not currency:
        indicators.append(
            Indicator(
                id="upi_missing_currency",
                category="upi_structure",
                title="Currency code omitted",
                severity=Severity.LOW,
                weight=6,
                description="An amount is pre-filled without specifying currency ('cu=INR').",
                evidence=[f"am={amount_str}"],
            )
        )

    # Amount validation
    if amount_str is not None:
        try:
            amount_val = Decimal(amount_str)
            if not amount_val.is_finite() or amount_val <= 0:
                is_valid_structure = False
                indicators.append(
                    Indicator(
                        id="upi_invalid_amount",
                        category="upi_amount",
                        title="Invalid or non-positive payment amount",
                        severity=Severity.HIGH,
                        weight=24,
                        description=(
                            f"The pre-filled amount ('{amount_str}') is zero, negative, or invalid."
                        ),
                        evidence=[f"am={amount_str}"],
                    )
                )
            elif amount_val >= Decimal("50000"):
                indicators.append(
                    Indicator(
                        id="upi_very_high_amount",
                        category="upi_amount",
                        title="Very high pre-filled payment amount",
                        severity=Severity.MEDIUM,
                        weight=20,
                        description=(
                            f"This request pre-fills ₹{amount_val:,.2f}. Verify the recipient and "
                            "purpose independently before entering your UPI PIN."
                        ),
                        evidence=[f"Amount: ₹{amount_val:,.2f}"],
                    )
                )
            elif amount_val >= Decimal("25000"):
                indicators.append(
                    Indicator(
                        id="upi_high_amount",
                        category="upi_amount",
                        title="High pre-filled payment amount",
                        severity=Severity.MEDIUM,
                        weight=14,
                        description=(
                            f"This request pre-fills ₹{amount_val:,.2f}. Confirm the recipient "
                            "name and amount carefully before proceeding."
                        ),
                        evidence=[f"Amount: ₹{amount_val:,.2f}"],
                    )
                )
        except InvalidOperation:
            is_valid_structure = False
            indicators.append(
                Indicator(
                    id="upi_invalid_amount",
                    category="upi_amount",
                    title="Unparseable payment amount",
                    severity=Severity.HIGH,
                    weight=24,
                    description=(
                        f"The pre-filled amount ('{amount_str}') is not a valid number."
                    ),
                    evidence=[f"am={amount_str}"],
                )
            )

    # Suspicious lure wording in VPA, payee name, or note
    combined_context = " ".join(part for part in (payee_vpa, payee_name, note) if part)
    lure_matches = sorted({m.group(0) for m in _UPI_LURE_RE.finditer(combined_context)})
    if lure_matches:
        indicators.append(
            Indicator(
                id="upi_refund_or_prize_lure",
                category="upi_context",
                title="Potential refund, prize, KYC, or support scam context",
                severity=Severity.CRITICAL,
                weight=36,
                description=(
                    "The payment details include terms commonly used in refund, cashback, prize, "
                    "KYC, or fake support scams. Scanning a QR code or paying via UPI sends money "
                    "out—you never pay or enter a PIN to receive money or refunds."
                ),
                evidence=[f"Terms found: {', '.join(lure_matches[:5])}"],
            )
        )

    # Suspicious payment instructions in transaction note
    if note:
        instruction_matches = sorted(
            {m.group(0).strip() for m in _UPI_PIN_INSTRUCTION_RE.finditer(note)}
        )
        if instruction_matches:
            indicators.append(
                Indicator(
                    id="upi_suspicious_note_instructions",
                    category="upi_context",
                    title="Suspicious payment instructions or urgency in note",
                    severity=Severity.MEDIUM,
                    weight=18,
                    description=(
                        "The transaction note contains urgent language or instructions asking you "
                        "to enter your PIN, approve a request, or pay to receive funds."
                    ),
                    evidence=instruction_matches[:3],
                )
            )

    # Brand/authority claim in payee name without merchant verification
    if payee_name and _IMPERSONATED_ORG_RE.search(payee_name):
        if not merchant_code:
            indicators.append(
                Indicator(
                    id="upi_unverified_org_claim",
                    category="upi_identity",
                    title="Unverified bank, brand, or authority name in payee field",
                    severity=Severity.HIGH,
                    weight=26,
                    description=(
                        "The payee name references a well-known bank, brand, or authority without "
                        "a merchant category code. Anyone can type a custom name in a UPI link—verify "
                        "the real recipient name inside your UPI app."
                    ),
                    evidence=[f"pn={payee_name}"],
                )
            )
        if payee_vpa and _name_and_vpa_mismatch(payee_name, payee_vpa):
            indicators.append(
                Indicator(
                    id="upi_name_vpa_mismatch",
                    category="upi_identity",
                    title="Declared payee name does not match UPI ID",
                    severity=Severity.LOW,
                    weight=12,
                    description=(
                        "The declared organization name does not appear to match the recipient "
                        "UPI handle—double-check this payment before approving."
                    ),
                    evidence=[f"pn={payee_name}", f"pa={payee_vpa}"],
                )
            )

    # Embedded external URL inside UPI parameters (never visited)
    if embedded_url:
        indicators.append(
            Indicator(
                id="upi_embedded_url",
                category="upi_structure",
                title="External URL embedded in UPI payment link",
                severity=Severity.MEDIUM,
                weight=18,
                description=(
                    "The UPI URI includes an extra 'url' parameter. ScamShield did not visit it."
                ),
                evidence=[_defang_if_url(embedded_url)],
            )
        )

    scoring = score_indicators(indicators)
    summary = build_summary(
        risk_level=scoring.risk_level,
        risk_score=scoring.risk_score,
        indicators=scoring.indicators,
        subject="UPI payment request",
    )
    if not scoring.indicators:
        summary = (
            "No common suspicious patterns were detected in this UPI payment request. "
            "ScamShield cannot verify who owns a UPI ID—always confirm the recipient name "
            "and amount in your UPI app before entering your PIN."
        )

    return AnalysisResponse(
        risk_score=scoring.risk_score,
        risk_level=scoring.risk_level,
        summary=summary,
        indicators=scoring.indicators,
        recommendations=scoring.recommendations,
        analysis_method=ANALYSIS_METHOD,
        upi_metadata=UpiMetadata(
            uri_scheme=uri_scheme,
            payee_vpa=payee_vpa,
            payee_name=payee_name,
            amount=amount_str,
            currency=currency.upper() if currency else None,
            transaction_note=note,
            transaction_ref=tx_ref,
            merchant_code=merchant_code,
            mode=mode,
            is_valid_structure=is_valid_structure,
        ),
        score_breakdown=scoring.breakdown,
    )


def analyze_qr_image(image_bytes: bytes) -> AnalysisResponse:
    """Validate and decode a PNG/JPEG QR image in memory, then analyze its payload."""
    if not image_bytes:
        raise QrProcessingError(
            "Uploaded image file is empty.",
            status_code=422,
            code="empty_image",
        )
    if len(image_bytes) > MAX_QR_IMAGE_BYTES:
        raise QrProcessingError(
            "Image file exceeds the 5 MB upload limit. Please upload a smaller PNG or JPEG image.",
            status_code=413,
            code="file_too_large",
        )
    if not _has_allowed_magic(image_bytes):
        raise QrProcessingError(
            "Unsupported image format. Please upload a valid PNG or JPEG image.",
            status_code=415,
            code="unsupported_media_type",
        )

    Image.MAX_IMAGE_PIXELS = MAX_QR_PIXELS
    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            image_format = (img.format or "").upper()
            if image_format not in ALLOWED_IMAGE_FORMATS:
                raise QrProcessingError(
                    "Unsupported image format. Please upload a PNG or JPEG image.",
                    status_code=415,
                    code="unsupported_media_type",
                )
            width, height = img.size
            if width <= 0 or height <= 0 or (width * height) > MAX_QR_PIXELS:
                raise QrProcessingError(
                    "Image dimensions exceed safe processing limits.",
                    status_code=422,
                    code="image_dimensions_invalid",
                )
            # Load and normalize mode for reliable decoding
            decode_img = img.convert("RGB") if img.mode not in ("RGB", "L") else img.copy()
    except QrProcessingError:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
        raise QrProcessingError(
            "Could not read the uploaded image. Ensure it is a valid, uncorrupted PNG or JPEG file.",
            status_code=422,
            code="invalid_image",
        ) from exc

    barcodes = zxingcpp.read_barcodes(
        decode_img,
        formats=zxingcpp.BarcodeFormat.QRCode | zxingcpp.BarcodeFormat.MicroQRCode,
    )
    if not barcodes:
        raise QrProcessingError(
            "No readable QR code was found in this image. Please upload a clearer, well-lit QR image.",
            status_code=422,
            code="qr_not_found",
        )

    # Prefer a UPI QR payload if multiple codes are present
    selected = next(
        (bc for bc in barcodes if (bc.text or "").strip().lower().startswith("upi://")),
        barcodes[0],
    )
    decoded_text = (selected.text or "").strip()
    if not decoded_text:
        raise QrProcessingError(
            "The QR code was detected but contained empty or unreadable data.",
            status_code=422,
            code="qr_empty_payload",
        )

    multiple_codes = len(barcodes) > 1
    content_type = _detect_qr_content_type(decoded_text)
    qr_meta = QrMetadata(
        decoded_content=_defang_if_url(decoded_text),
        content_type=content_type,  # type: ignore[arg-type]
        qr_format=str(selected.format),
        image_format=image_format,
        image_dimensions=f"{width}x{height}",
        multiple_codes_detected=multiple_codes,
    )

    if content_type == "upi_uri":
        base_result = analyze_upi(decoded_text)
    elif content_type == "url":
        base_result = analyze_url(decoded_text)
        if base_result.risk_score == 0:
            base_result.summary = (
                "QR code decoded to a website URL with no common structural red flags. "
                "A successfully decoded QR is not guaranteed safe—verify the website address "
                "before opening it or entering any details."
            )
    else:
        base_result = analyze_message(decoded_text)
        if base_result.risk_score == 0:
            base_result.summary = (
                "QR code decoded to plain text with no common scam indicators detected. "
                "Note that decoding a QR code does not verify that its content is trustworthy."
            )

    if multiple_codes:
        extra_indicator = Indicator(
            id="qr_multiple_codes",
            category="upi_structure",
            title="Multiple QR codes found in image",
            severity=Severity.LOW,
            weight=8,
            description=(
                "More than one QR code was detected in the uploaded image. ScamShield analyzed "
                "the primary code—verify that no sticker or overlay QR was placed over an original."
            ),
            evidence=[f"Codes detected: {len(barcodes)}"],
        )
        scoring = score_indicators([*base_result.indicators, extra_indicator])
        base_result.indicators = scoring.indicators
        base_result.risk_score = scoring.risk_score
        base_result.risk_level = scoring.risk_level
        base_result.recommendations = scoring.recommendations
        base_result.score_breakdown = scoring.breakdown

    base_result.qr_metadata = qr_meta
    return base_result
