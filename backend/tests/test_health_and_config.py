"""Tests for health endpoints, configuration, and privacy logging."""

import logging

import httpx
import pytest

from app.core.config import Settings
from app.core.logging import PrivacyFilter
from app.main import app


def _async_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    )


@pytest.mark.asyncio
async def test_health_endpoint() -> None:
    async with _async_client() as client:
        response = await client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["modules"]["message"] == "active"
    assert body["modules"]["url"] == "active"
    assert body["modules"]["qr"] == "active"
    assert body["modules"]["phone"] == "active"
    assert body["modules"]["investment"] == "active"


@pytest.mark.asyncio
async def test_health_v1_endpoint() -> None:
    async with _async_client() as client:
        response = await client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_cors_allows_local_vite_origin() -> None:
    async with _async_client() as client:
        response = await client.options(
            "/api/v1/analyze/message",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_settings_parses_comma_separated_cors_origins() -> None:
    settings = Settings(cors_origins="http://localhost:5173, http://127.0.0.1:5173 , ")
    assert settings.cors_origins_list == [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]


def test_privacy_filter_redacts_secrets_and_long_numbers() -> None:
    log_filter = PrivacyFilter()
    record = logging.LogRecord(
        name="scamshield.test",
        level=logging.INFO,
        pathname="",
        lineno=1,
        msg="api_key=supersecret123 otp_num=9876543210",
        args=(),
        exc_info=None,
    )
    assert log_filter.filter(record) is True
    assert "supersecret123" not in record.msg
    assert "9876543210" not in record.msg
    assert "[REDACTED]" in record.msg
    assert "[REDACTED_NUM]" in record.msg
