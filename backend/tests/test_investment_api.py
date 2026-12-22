"""API integration tests for POST /api/v1/analyze/investment."""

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
async def test_analyze_investment_endpoint_returns_expected_schema() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/investment",
            json={
                "investment_offer": (
                    "Invest ₹5,000 today and get ₹50,000 in 7 days! "
                    "Guaranteed returns, limited slots, pay withdrawal fee to unlock."
                ),
                "platform": "Telegram",
                "claimed_company": "AlphaWealth VIP",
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

    assert body["analysis_method"] == "deterministic_rules"
    assert body["risk_level"] == "CRITICAL"
    assert body["risk_score"] >= 75
    assert len(body["indicators"]) >= 3
    assert all(len(ind["evidence"]) >= 1 for ind in body["indicators"])


@pytest.mark.asyncio
async def test_analyze_investment_education_returns_low() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/investment",
            json={
                "investment_offer": (
                    "Financial literacy guide: compound interest in diversified index funds "
                    "over 15 years is subject to market risk and never guaranteed."
                ),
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
        {"investment_offer": ""},
        {"investment_offer": "   \n\t  "},
        {},
        {"investment_offer": "a" * 5001},
        {"investment_offer": "Valid text", "platform": "p" * 121},
        {"investment_offer": "Valid text", "claimed_company": "c" * 201},
        {"investment_offer": "Valid text", "extra_field": True},
        {"investment_offer": 12345},
    ],
)
async def test_analyze_investment_rejects_invalid_inputs(payload: dict) -> None:
    async with _async_client() as client:
        response = await client.post("/api/v1/analyze/investment", json=payload)
    assert response.status_code == 422
    body = response.json()
    assert body["error"] == "validation_error"
    assert isinstance(body["details"], list)


@pytest.mark.asyncio
async def test_investment_endpoint_does_not_log_raw_offer_or_company(
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary_offer = "SECRET_INVESTMENT_CANARY_778899 guaranteed returns"
    canary_company = "SECRET_COMPANY_XYZ"
    with caplog.at_level(logging.INFO, logger="scamshield"):
        async with _async_client() as client:
            response = await client.post(
                "/api/v1/analyze/investment",
                json={
                    "investment_offer": canary_offer,
                    "platform": "Telegram",
                    "claimed_company": canary_company,
                },
            )
    assert response.status_code == 200
    assert canary_offer not in caplog.text
    assert canary_company not in caplog.text
