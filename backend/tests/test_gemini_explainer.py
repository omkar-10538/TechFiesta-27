"""Mocked unit and integration tests for the common Gemini AI explanation layer."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from google.genai import errors as genai_errors
from PIL import Image
import zxingcpp

from app.core.config import Settings
from app.main import app
from app.schemas.analysis import RiskLevel
from app.services.gemini_explainer import (
    _build_minimized_payload,
    enrich_with_gemini_explanation,
)
from app.services.investment_analysis import analyze_investment
from app.services.message_analysis import analyze_message
from app.services.phone_analysis import analyze_phone
from app.services.qr_analysis import analyze_upi
from app.services.url_analysis import analyze_url


def _settings_with_key(model: str = "gemini-3.8-flash") -> Settings:
    return Settings(
        gemini_api_key="test-fake-gemini-key",
        gemini_model=model,
        gemini_timeout_seconds=5.0,
        gemini_outer_timeout_seconds=6.0,
    )


def _mock_client_returning(text: str) -> tuple[MagicMock, AsyncMock]:
    mock_generate = AsyncMock(return_value=SimpleNamespace(text=text))
    mock_client = MagicMock()
    mock_client.aio.models.generate_content = mock_generate
    return mock_client, mock_generate


@pytest.mark.asyncio
async def test_successful_gemini_explanation_and_critical_preservation() -> None:
    base = analyze_message(
        "URGENT: Your SBI account will be blocked today. Share OTP at https://kyc.evil.xyz"
    )
    assert base.risk_level == RiskLevel.CRITICAL
    first_id = base.indicators[0].id

    payload = json.dumps(
        {
            "summary_explanation": "This message pressures you to act fast and asks for sensitive details.",
            "indicator_explanations": [
                {
                    "indicator_id": first_id,
                    "why_suspicious": "Legitimate banks never ask for OTPs via unsolicited links.",
                }
            ],
            "contextual_observations": [
                "Urgency combined with account-blocking threats is a common social-engineering pattern."
            ],
            "recommended_actions": [
                "Open your official bank app directly instead of clicking links."
            ],
            "uncertainty_and_limitations": "Automated checks highlight risk signals, not confirmed proof.",
        }
    )
    mock_client, _ = _mock_client_returning(payload)

    with patch("app.services.gemini_explainer._create_client", return_value=mock_client):
        enriched = await enrich_with_gemini_explanation(
            "message", base, settings=_settings_with_key()
        )

    assert enriched.risk_score == base.risk_score
    assert enriched.risk_level == RiskLevel.CRITICAL
    assert enriched.indicators == base.indicators
    assert enriched.recommendations == base.recommendations
    assert enriched.ai_explanation is not None
    assert enriched.ai_explanation.status == "available"
    assert enriched.ai_explanation.model == "gemini-3.8-flash"
    assert len(enriched.ai_explanation.indicator_explanations) == 1
    assert enriched.ai_explanation.indicator_explanations[0].indicator_id == first_id


@pytest.mark.asyncio
async def test_hallucinated_indicator_ids_are_dropped() -> None:
    base = analyze_url("https://www.sbi.co.in.evil.xyz/verify?otp=123456")
    valid_id = base.indicators[0].id

    payload = json.dumps(
        {
            "summary_explanation": "Lookalike domain and sensitive query parameter detected.",
            "indicator_explanations": [
                {"indicator_id": valid_id, "why_suspicious": "Valid grounded explanation."},
                {"indicator_id": "hallucinated_fake_id_999", "why_suspicious": "Invented."},
            ],
            "contextual_observations": ["Subdomains can mimic official banks."],
            "recommended_actions": ["Type the official bank URL manually."],
            "uncertainty_and_limitations": "Offline structural check only.",
        }
    )
    mock_client, _ = _mock_client_returning(payload)

    with patch("app.services.gemini_explainer._create_client", return_value=mock_client):
        enriched = await enrich_with_gemini_explanation(
            "url", base, settings=_settings_with_key()
        )

    assert enriched.ai_explanation is not None
    assert enriched.ai_explanation.status == "available"
    returned_ids = [item.indicator_id for item in enriched.ai_explanation.indicator_explanations]
    assert returned_ids == [valid_id]
    assert "hallucinated_fake_id_999" not in returned_ids


@pytest.mark.asyncio
async def test_missing_api_key_falls_back_gracefully() -> None:
    base = analyze_phone(
        "+91 98765 43210",
        caller_description="Caller claiming to be bank support asked for my OTP.",
    )
    settings = Settings(gemini_api_key=None, gemini_model="gemini-3.8-flash")
    enriched = await enrich_with_gemini_explanation("phone", base, settings=settings)

    assert enriched.risk_score == base.risk_score
    assert enriched.risk_level == base.risk_level
    assert enriched.indicators == base.indicators
    assert enriched.ai_explanation is not None
    assert enriched.ai_explanation.status == "unavailable"
    assert enriched.ai_explanation.unavailable_reason is not None


@pytest.mark.asyncio
async def test_invalid_api_key_falls_back_gracefully() -> None:
    base = analyze_upi("upi://pay?pa=refund@okaxis&am=5000&tn=refund")
    mock_client = MagicMock()
    mock_client.aio.models.generate_content = AsyncMock(
        side_effect=genai_errors.APIError(401, {"error": {"message": "API key not valid"}})
    )

    with patch("app.services.gemini_explainer._create_client", return_value=mock_client):
        enriched = await enrich_with_gemini_explanation(
            "upi", base, settings=_settings_with_key()
        )

    assert enriched.risk_score == base.risk_score
    assert enriched.risk_level == base.risk_level
    assert enriched.ai_explanation is not None
    assert enriched.ai_explanation.status == "unavailable"
    assert "credentials" in (enriched.ai_explanation.unavailable_reason or "").lower()


@pytest.mark.asyncio
async def test_timeout_falls_back_gracefully() -> None:
    base = analyze_investment("Guaranteed 10x returns in 7 days! Limited slots.")
    mock_client = MagicMock()
    mock_client.aio.models.generate_content = AsyncMock(side_effect=TimeoutError())

    with patch("app.services.gemini_explainer._create_client", return_value=mock_client):
        enriched = await enrich_with_gemini_explanation(
            "investment", base, settings=_settings_with_key()
        )

    assert enriched.risk_score == base.risk_score
    assert enriched.risk_level == base.risk_level
    assert enriched.indicators == base.indicators
    assert enriched.ai_explanation is not None
    assert enriched.ai_explanation.status == "unavailable"
    assert "timed out" in (enriched.ai_explanation.unavailable_reason or "").lower()


@pytest.mark.asyncio
async def test_http_429_rate_limit_falls_back_gracefully() -> None:
    base = analyze_message("Share your OTP immediately to avoid KYC suspension.")
    mock_client = MagicMock()
    mock_client.aio.models.generate_content = AsyncMock(
        side_effect=genai_errors.APIError(429, {"error": {"message": "Resource exhausted"}})
    )

    with patch("app.services.gemini_explainer._create_client", return_value=mock_client):
        enriched = await enrich_with_gemini_explanation(
            "message", base, settings=_settings_with_key()
        )

    assert enriched.risk_score == base.risk_score
    assert enriched.risk_level == base.risk_level
    assert enriched.ai_explanation is not None
    assert enriched.ai_explanation.status == "unavailable"
    assert "rate-limited" in (enriched.ai_explanation.unavailable_reason or "").lower()


@pytest.mark.asyncio
async def test_invalid_json_falls_back_gracefully() -> None:
    base = analyze_url("http://192.168.1.50/login")
    mock_client, _ = _mock_client_returning("not valid json {{{")

    with patch("app.services.gemini_explainer._create_client", return_value=mock_client):
        enriched = await enrich_with_gemini_explanation(
            "url", base, settings=_settings_with_key()
        )

    assert enriched.risk_score == base.risk_score
    assert enriched.risk_level == base.risk_level
    assert enriched.ai_explanation is not None
    assert enriched.ai_explanation.status == "unavailable"


def test_minimized_payload_omits_raw_phone_and_upi_vpa() -> None:
    phone_res = analyze_phone("+91 98765 43210", caller_description="Asked for OTP")
    phone_payload = _build_minimized_payload("phone", phone_res)
    serialized_phone = json.dumps(phone_payload)
    assert "98765" not in serialized_phone
    assert "43210" not in serialized_phone

    upi_res = analyze_upi("upi://pay?pa=secretvpa123@okaxis&am=1000")
    upi_payload = _build_minimized_payload("upi", upi_res)
    serialized_upi = json.dumps(upi_payload)
    assert "secretvpa123" not in serialized_upi


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("endpoint", "body"),
    [
        ("/api/v1/analyze/message", {"message": "URGENT: Share OTP to unblock account"}),
        ("/api/v1/analyze/url", {"url": "https://sbi.evil.xyz/login"}),
        ("/api/v1/analyze/upi", {"uri": "upi://pay?pa=refund@okaxis&am=2000&tn=refund"}),
        (
            "/api/v1/analyze/phone",
            {"phone_number": "+919876543210", "caller_description": "Asked for OTP"},
        ),
        (
            "/api/v1/analyze/investment",
            {"investment_offer": "Guaranteed 10x returns in 7 days!"},
        ),
    ],
)
async def test_all_five_scanners_integrate_gemini_with_fallback(
    endpoint: str,
    body: dict,
) -> None:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.post(endpoint, json=body)

    assert response.status_code == 200
    data = response.json()
    assert data["ai_explanation"] is not None
    assert data["ai_explanation"]["status"] in ("available", "unavailable")
    assert data["risk_score"] > 0


@pytest.mark.asyncio
async def test_qr_endpoint_integrates_gemini_with_fallback() -> None:
    matrix = zxingcpp.create_barcode(
        "upi://pay?pa=refund-demo@okaxis&am=4999&tn=refund",
        zxingcpp.BarcodeFormat.QRCode,
    )
    img = Image.fromarray(matrix.to_image(scale=6)).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.post(
            "/api/v1/analyze/qr",
            files={"file": ("test_qr.png", buf.getvalue(), "image/png")},
        )

    assert response.status_code == 200
    data = response.json()
    assert data["ai_explanation"] is not None
    assert data["ai_explanation"]["status"] in ("available", "unavailable")
    assert data["risk_score"] > 0
