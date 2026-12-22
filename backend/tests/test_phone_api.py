"""API integration tests for POST /api/v1/analyze/phone."""

import logging

import httpx
import pytest

from app.main import app


def _async_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    )


@pytest.mark.asyncio
async def test_analyze_phone_endpoint_returns_expected_schema() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/phone",
            json={
                "phone_number": "+91 98765 43210",
                "country_code": "IN",
                "caller_description": (
                    "Caller claiming to be bank support said my account will be blocked "
                    "and asked for my OTP immediately."
                ),
            },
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
        "extracted_phone_numbers",
        "phone_metadata",
        "disclaimer",
    ):
        assert field in body

    assert body["analysis_method"] == "deterministic_rules"
    assert body["risk_level"] == "CRITICAL"
    assert body["risk_score"] >= 75
    assert body["phone_metadata"]["is_valid_number"] is True
    assert body["phone_metadata"]["region_code"] == "IN"
    assert len(body["extracted_phone_numbers"]) == 1


@pytest.mark.asyncio
async def test_analyze_phone_unfamiliar_number_stays_low() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/phone",
            json={
                "phone_number": "9876543210",
                "caller_description": "Unknown number, missed call.",
            },
        )
    assert response.status_code == 200
    body = response.json()
    assert body["risk_score"] == 0
    assert body["risk_level"] == "LOW"
    assert body["indicators"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {"phone_number": ""},
        {"phone_number": "   \n\t  "},
        {},
        {"phone_number": "+919876543210", "country_code": "INVALID_CC"},
        {"phone_number": "+919876543210", "extra_field": True},
        {"phone_number": "9" * 65},
    ],
)
async def test_analyze_phone_rejects_invalid_inputs(payload: dict) -> None:
    async with _async_client() as client:
        response = await client.post("/api/v1/analyze/phone", json=payload)
    assert response.status_code == 422
    body = response.json()
    assert body["error"] == "validation_error"
    assert isinstance(body["details"], list)


@pytest.mark.asyncio
async def test_phone_endpoint_does_not_log_raw_number_or_description(
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary_desc = "SECRET_CALLER_CANARY_445566"
    with caplog.at_level(logging.INFO, logger="scamshield"):
        async with _async_client() as client:
            response = await client.post(
                "/api/v1/analyze/phone",
                json={
                    "phone_number": "+91 98111 22334",
                    "caller_description": canary_desc,
                },
            )
    assert response.status_code == 200
    assert canary_desc not in caplog.text
    assert "98111" not in caplog.text
