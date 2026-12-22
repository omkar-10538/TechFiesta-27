"""API integration tests for POST /api/v1/analyze/url."""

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
async def test_analyze_url_endpoint_returns_expected_schema() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/url",
            json={"url": "https://www.sbi.co.in.evil.xyz/verify?otp=123456"},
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
        "url_metadata",
        "disclaimer",
    ):
        assert field in body

    assert body["analysis_method"] == "deterministic_rules"
    assert body["risk_level"] in ("HIGH", "CRITICAL")
    assert body["url_metadata"]["registered_domain"] == "evil.xyz"
    assert body["url_metadata"]["defanged_url"].startswith("hxxps://")


@pytest.mark.asyncio
async def test_analyze_url_legitimate_returns_low() -> None:
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/url",
            json={"url": "https://www.wikipedia.org/wiki/India"},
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
        {"url": ""},
        {"url": "   \n  "},
        {},
        {"url": "not a url"},
        {"url": "javascript:alert(1)"},
        {"url": "ftp://example.com/file"},
        {"url": "file:///etc/passwd"},
        {"url": "https://example.com/has space"},
        {"url": "https://example.com:99999/badport"},
        {"url": "https://"},
        {"url": "https://example.com/" + ("a" * 2050)},
        {"url": "https://example.com", "extra_field": True},
        {"url": 12345},
    ],
)
async def test_analyze_url_rejects_invalid_inputs(payload: dict) -> None:
    async with _async_client() as client:
        response = await client.post("/api/v1/analyze/url", json=payload)
    assert response.status_code == 422
    body = response.json()
    assert body["error"] == "validation_error"
    assert isinstance(body["details"], list)


@pytest.mark.asyncio
async def test_url_endpoint_does_not_log_raw_url_or_params(
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary = "SECRET_TOKEN_CANARY_9876"
    with caplog.at_level(logging.INFO, logger="scamshield"):
        async with _async_client() as client:
            response = await client.post(
                "/api/v1/analyze/url",
                json={"url": f"https://secure-bank.example/login?token={canary}"},
            )
    assert response.status_code == 200
    assert canary not in caplog.text
    assert "secure-bank.example" not in caplog.text


@pytest.mark.asyncio
async def test_url_validation_error_does_not_echo_secret_value() -> None:
    canary = "PRIVATE_SECRET_URL_CANARY"
    async with _async_client() as client:
        response = await client.post(
            "/api/v1/analyze/url",
            json={"url": f"javascript:{canary}"},
        )
    assert response.status_code == 422
    assert canary not in response.text
