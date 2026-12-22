"""API integration tests for POST /api/v1/analyze/message."""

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
async def test_analyze_message_endpoint_returns_expected_schema() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/message",
            json={
                "message": (
                    "URGENT: Your bank account will be blocked today. "
                    "Update your KYC immediately at https://kyc-update.example"
                ),
                "channel": "sms",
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
        "disclaimer",
    ):
        assert field in body

    assert isinstance(body["risk_score"], int)
    assert 75 <= body["risk_score"] <= 100
    assert body["risk_level"] == "CRITICAL"
    assert body["analysis_method"] == "deterministic_rules"
    assert len(body["indicators"]) >= 3
    assert len(body["recommendations"]) >= 1


@pytest.mark.asyncio
async def test_analyze_message_benign_returns_low() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/message",
            json={"message": "Hey, are we still meeting for coffee at 5 pm?"},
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
        {"message": ""},
        {"message": "   \n\t  "},
        {},
        {"message": "ok", "unexpected_field": "nope"},
        {"message": 12345},
        {"message": "ok", "channel": "fax"},
        {"message": "a" * 5001},
    ],
)
async def test_analyze_message_rejects_invalid_inputs(payload: dict) -> None:
    async with _async_client() as client:
        response = await client.post("/api/v1/analyze/message", json=payload)
    assert response.status_code == 422
    body = response.json()
    assert body["error"] == "validation_error"
    assert isinstance(body["details"], list)


@pytest.mark.asyncio
async def test_validation_error_does_not_echo_sensitive_message_content() -> None:
    secret_text = "SECRET_OTP_998877 " + ("x" * 5005)
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/message",
            json={"message": secret_text},
        )
    assert response.status_code == 422
    assert "SECRET_OTP_998877" not in response.text


@pytest.mark.asyncio
async def test_endpoint_does_not_log_raw_message_text(caplog: pytest.LogCaptureFixture) -> None:
    canary = "PRIVATE_CANARY_TOKEN_XYZ"
    with caplog.at_level(logging.INFO, logger="scamshield"):
        async with _async_client() as client:
            response = await client.post(
                "/api/v1/analyze/message",
                json={"message": f"Hi, this is {canary}. Share your OTP immediately."},
            )
    assert response.status_code == 200
    assert canary not in caplog.text
