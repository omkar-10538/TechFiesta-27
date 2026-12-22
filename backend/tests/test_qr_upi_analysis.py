"""Unit tests for in-memory QR decoding and deterministic UPI analysis."""

import io

import pytest
import zxingcpp
from PIL import Image

from app.schemas.analysis import RiskLevel
from app.services.qr_analysis import (
    ANALYSIS_METHOD,
    MAX_QR_IMAGE_BYTES,
    QrProcessingError,
    analyze_qr_image,
    analyze_upi,
)


def _make_qr_bytes(payload: str, fmt: str = "PNG") -> bytes:
    barcode = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    arr = zxingcpp.write_barcode_to_image(barcode, scale=6)
    img = Image.fromarray(arr).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def test_benign_personal_upi_uri_is_not_flagged() -> None:
    res = analyze_upi(
        "upi://pay?pa=anita.sharma@okaxis&pn=Anita%20Sharma&am=450&cu=INR&tr=TXN12345"
    )
    assert res.risk_score == 0
    assert res.risk_level == RiskLevel.LOW
    assert res.indicators == []
    assert res.analysis_method == ANALYSIS_METHOD
    assert res.upi_metadata is not None
    assert res.upi_metadata.payee_vpa == "anita.sharma@okaxis"
    assert res.upi_metadata.payee_name == "Anita Sharma"
    assert res.upi_metadata.amount == "450"
    assert res.upi_metadata.currency == "INR"
    assert res.upi_metadata.transaction_ref == "TXN12345"
    assert res.upi_metadata.is_valid_structure is True
    assert "cannot verify" in res.upi_metadata.identity_note.lower()


def test_bare_vpa_benign_and_suspicious() -> None:
    benign = analyze_upi("rahul.verma@ybl")
    assert benign.risk_level == RiskLevel.LOW
    assert benign.risk_score == 0
    assert benign.upi_metadata is not None
    assert benign.upi_metadata.uri_scheme == "vpa_only"

    suspicious = analyze_upi("sbi.kyc.refund@okicici")
    assert suspicious.risk_score > 0
    assert any(ind.id == "upi_refund_or_prize_lure" for ind in suspicious.indicators)


def test_frontend_sample_refund_upi_uri() -> None:
    res = analyze_upi("upi://pay?pa=refund-demo@example&am=4999&cu=INR")
    ids = {ind.id for ind in res.indicators}
    assert "upi_refund_or_prize_lure" in ids
    assert "upi_missing_payee_name" in ids
    assert res.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_missing_and_malformed_payee_info() -> None:
    missing = analyze_upi("upi://pay?am=500&cu=INR")
    assert "upi_missing_payee" in {ind.id for ind in missing.indicators}
    assert missing.upi_metadata is not None
    assert missing.upi_metadata.is_valid_structure is False

    malformed = analyze_upi("upi://pay?pa=not-a-valid-vpa&am=500&cu=INR")
    assert "upi_malformed_vpa" in {ind.id for ind in malformed.indicators}
    assert malformed.upi_metadata is not None
    assert malformed.upi_metadata.is_valid_structure is False


def test_unusual_and_invalid_amounts() -> None:
    negative = analyze_upi("upi://pay?pa=shop@upi&pn=Shop&am=-250&cu=INR")
    assert "upi_invalid_amount" in {ind.id for ind in negative.indicators}

    zero = analyze_upi("upi://pay?pa=shop@upi&pn=Shop&am=0&cu=INR")
    assert "upi_invalid_amount" in {ind.id for ind in zero.indicators}

    non_numeric = analyze_upi("upi://pay?pa=shop@upi&pn=Shop&am=abc&cu=INR")
    assert "upi_invalid_amount" in {ind.id for ind in non_numeric.indicators}

    very_high = analyze_upi("upi://pay?pa=shop@upi&pn=Shop&am=75000&cu=INR")
    assert "upi_very_high_amount" in {ind.id for ind in very_high.indicators}


def test_collect_mandate_duplicate_params_and_mismatch() -> None:
    res = analyze_upi(
        "upi://collect?pa=rohit99@ybl&pa=other@ybl&pn=HDFC%20Bank%20Official"
        "&am=5000&cu=USD&tn=Urgent%20enter%20PIN%20to%20receive%20refund"
    )
    ids = {ind.id for ind in res.indicators}
    assert "upi_collect_or_mandate_uri" in ids
    assert "upi_duplicate_params" in ids
    assert "upi_invalid_currency" in ids
    assert "upi_suspicious_note_instructions" in ids
    assert "upi_unverified_org_claim" in ids
    assert "upi_name_vpa_mismatch" in ids
    assert res.risk_level == RiskLevel.CRITICAL


def test_embedded_url_in_upi_uri() -> None:
    res = analyze_upi(
        "upi://pay?pa=merchant@upi&pn=Merchant&am=100&cu=INR&url=https://evil.xyz/pay"
    )
    assert "upi_embedded_url" in {ind.id for ind in res.indicators}


def test_valid_png_and_jpeg_upi_qr_decode() -> None:
    payload = "upi://pay?pa=sharma.kirana@ybl&pn=Sharma%20Kirana&am=120&cu=INR"
    for fmt in ("PNG", "JPEG"):
        img_bytes = _make_qr_bytes(payload, fmt=fmt)
        res = analyze_qr_image(img_bytes)
        assert res.qr_metadata is not None
        assert res.qr_metadata.content_type == "upi_uri"
        assert res.qr_metadata.image_format == fmt
        assert res.upi_metadata is not None
        assert res.upi_metadata.payee_vpa == "sharma.kirana@ybl"
        assert res.risk_level == RiskLevel.LOW


def test_qr_containing_phishing_url_reuses_url_analyzer() -> None:
    img_bytes = _make_qr_bytes("https://www.sbi.co.in.evil.xyz/verify?otp=1234", fmt="PNG")
    res = analyze_qr_image(img_bytes)
    assert res.qr_metadata is not None
    assert res.qr_metadata.content_type == "url"
    assert res.qr_metadata.decoded_content.startswith("hxxps://")
    assert res.url_metadata is not None
    assert res.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_qr_containing_benign_url_warns_not_guaranteed_safe() -> None:
    img_bytes = _make_qr_bytes("https://www.wikipedia.org/wiki/India", fmt="PNG")
    res = analyze_qr_image(img_bytes)
    assert res.risk_level == RiskLevel.LOW
    assert "not guaranteed safe" in res.summary.lower()


def test_qr_containing_scam_text_reuses_message_analyzer() -> None:
    img_bytes = _make_qr_bytes(
        "URGENT: Share your OTP immediately or your bank account will be blocked!",
        fmt="PNG",
    )
    res = analyze_qr_image(img_bytes)
    assert res.qr_metadata is not None
    assert res.qr_metadata.content_type == "text"
    assert res.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_qr_rejects_blank_corrupt_empty_unsupported_and_oversized() -> None:
    # Blank image (no QR)
    blank_buf = io.BytesIO()
    Image.new("RGB", (200, 200), color="white").save(blank_buf, format="PNG")
    with pytest.raises(QrProcessingError) as exc_blank:
        analyze_qr_image(blank_buf.getvalue())
    assert exc_blank.value.status_code == 422
    assert exc_blank.value.code == "qr_not_found"

    # Empty bytes
    with pytest.raises(QrProcessingError) as exc_empty:
        analyze_qr_image(b"")
    assert exc_empty.value.status_code == 422

    # Corrupted PNG header
    with pytest.raises(QrProcessingError) as exc_corrupt:
        analyze_qr_image(b"\x89PNG\r\n\x1a\nnot_valid_png_body")
    assert exc_corrupt.value.status_code == 422
    assert exc_corrupt.value.code == "invalid_image"

    # Unsupported GIF format
    gif_buf = io.BytesIO()
    Image.new("RGB", (100, 100), color="white").save(gif_buf, format="GIF")
    with pytest.raises(QrProcessingError) as exc_gif:
        analyze_qr_image(gif_buf.getvalue())
    assert exc_gif.value.status_code == 415

    # Unsupported SVG text
    with pytest.raises(QrProcessingError) as exc_svg:
        analyze_qr_image(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>")
    assert exc_svg.value.status_code == 415

    # Oversized upload
    with pytest.raises(QrProcessingError) as exc_big:
        analyze_qr_image(b"x" * (MAX_QR_IMAGE_BYTES + 1))
    assert exc_big.value.status_code == 413
