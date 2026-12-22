"""Centralised configuration for the ScamShield backend."""

from functools import lru_cache
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "ScamShield API"
    app_version: str = "0.1.0"
    api_v1_prefix: str = "/api/v1"
    environment: str = "development"
    log_level: str = "INFO"

    # Comma-separated list of allowed frontend origins for CORS
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Input validation boundaries
    max_message_length: int = 5000

    # Optional future provider settings (strictly server-side, never exposed)
    gemini_api_key: SecretStr | None = None
    gemini_model: str = "gemini-3.8-flash"
    gemini_timeout_seconds: float = 15.0
    gemini_outer_timeout_seconds: float = 18.0
    enable_web_risk: bool = False
    web_risk_api_key: SecretStr | None = None

    @property
    def cors_origins_list(self) -> list[str]:
        """Return validated list of CORS origin strings."""
        origins = [item.strip() for item in self.cors_origins.split(",") if item.strip()]
        return origins or ["http://localhost:5173", "http://127.0.0.1:5173"]


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
