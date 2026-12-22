"""API integration tests for POST /api/v1/analyze/qr and POST /api/v1/analyze/upi."""

import io
import logging

import httpx
import pytest
import zxingcpp
from PIL import Image

from app.main import app
from app.services.qr_analysis import MAX_QR_IMAGE_BYTES


def _async_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    )


def _make_qr_bytes(payload: str, fmt: str = "PNG") -> bytes:
    barcode = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    arr = zxingcpp.write_barcode_to_image(barcode, scale=6)
    img = Image.fromarray(arr).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


@pytest.mark.asyncio
async def test_upi_endpoint_returns_expected_schema() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/upi",
            json={"uri": "upi://pay?pa=refund-demo@example&am=4999&cu=INR"},
        )
    assert response.status_code == 200
    body = response.json()
    for field in (
        "risk_score",
        "risk_level",
        "summary",
        "indicators",
        "recommendations",
        "analysis_method",
        "upi_metadata",
        "disclaimer",
    ):
        assert field in body
    assert body["analysis_method"] == "deterministic_rules"
    assert body["upi_metadata"]["payee_vpa"] == "refund-demo@example"
    assert body["upi_metadata"]["amount"] == "4999"


@pytest.mark.asyncio
async def test_upi_endpoint_benign_returns_low() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/upi",
            json={"uri": "upi://pay?pa=anita.sharma@okaxis&pn=Anita%20Sharma&am=250&cu=INR"},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["risk_score"] == 0
    assert body["risk_level"] == "LOW"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {"uri": ""},
        {"uri": "   "},
        {},
        {"uri": "not a upi uri"},
        {"uri": "https://example.com"},
        {"uri": "upi://pay", "extra_field": 1},
        {"uri": 12345},
        {"uri": "upi://pay?pa=" + ("a" * 2050)},
    ],
)
async def test_upi_endpoint_rejects_invalid_inputs(payload: dict) -> None:
    async with _async_client() as client:
        response = await client.post("/api/v1/analyze/upi", json=payload)
    assert response.status_code == 422
    assert response.json()["error"] == "validation_error"


@pytest.mark.asyncio
async def test_qr_endpoint_valid_png_upload() -> None:
    qr_bytes = _make_qr_bytes("upi://pay?pa=shop@ybl&pn=Local%20Shop&am=150&cu=INR", fmt="PNG")
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/qr",
            files={"file": ("qr.png", qr_bytes, "image/png")},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["qr_metadata"]["content_type"] == "upi_uri"
    assert body["qr_metadata"]["image_format"] == "PNG"
    assert body["upi_metadata"]["payee_vpa"] == "shop@ybl"
    assert body["risk_level"] == "LOW"


@pytest.mark.asyncio
async def test_qr_endpoint_rejects_unsupported_and_oversized_and_blank() -> None:
    async with _async_client() as client:
        # Unsupported text/SVG file disguised with .png filename
        res_svg = await client.post(
            "/api/v1/analyze/qr",
            files={"file": ("fake.png", b"<svg></svg>", "image/svg+xml")},
        )
        assert res_svg.status_code == 415
        assert res_svg.json()["error"] == "unsupported_media_type"

        # Oversized upload (> 5 MB)
        res_big = await client.post(
            "/api/v1/analyze/qr",
            files={"file": ("big.png", b"a" * (MAX_QR_IMAGE_BYTES + 1), "image/png")},
        )
        assert res_big.status_code == 413
        assert res_big.json()["error"] == "file_too_large"

        # Blank PNG with no QR code
        buf = io.BytesIO()
        Image.new("RGB", (150, 150), "white").save(buf, format="PNG")
        res_blank = await client.post(
            "/api/v1/analyze/qr",
            files={"file": ("blank.png", buf.getvalue(), "image/png")},
        )
        assert res_blank.status_code == 422
        assert res_blank.json()["error"] == "qr_not_found"


@pytest.mark.asyncio
async def test_qr_and_upi_endpoints_do_not_log_sensitive_vpa(
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary_vpa = "privatecanary99@okaxis"
    qr_bytes = _make_qr_bytes(f"upi://pay?pa={canary_vpa}&pn=Private&am=100&cu=INR")
    with caplog.at_level(logging.INFO, logger="scamshield"):
        async with _async_client() as client:
            r1 = await client.post(
                "/api/v1/analyze/upi",
                json={"uri": f"upi://pay?pa={canary_vpa}&am=100&cu=INR"},
            )
            r2 = await client.post(
                "/api/v1/analyze/qr",
                files={"file": ("test.png", qr_bytes, "image/png")},
            )
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert canary_vpa not in caplog.text
