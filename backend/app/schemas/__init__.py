"""Pydantic request, response, and error schemas."""

from app.schemas.analysis import (
    AnalysisResponse,
    ExtractedPhone,
    ExtractedUrl,
    HealthResponse,
    Indicator,
    MessageAnalysisRequest,
    QrMetadata,
    RiskLevel,
    ScoreBreakdown,
    Severity,
    UpiAnalysisRequest,
    UpiMetadata,
    UrlAnalysisRequest,
    UrlMetadata,
)
from app.schemas.errors import ErrorDetail, ErrorResponse

__all__ = [
    "AnalysisResponse",
    "ErrorDetail",
    "ErrorResponse",
    "ExtractedPhone",
    "ExtractedUrl",
    "HealthResponse",
    "Indicator",
    "MessageAnalysisRequest",
    "QrMetadata",
    "RiskLevel",
    "ScoreBreakdown",
    "Severity",
    "UpiAnalysisRequest",
    "UpiMetadata",
    "UrlAnalysisRequest",
    "UrlMetadata",
]
