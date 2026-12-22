"""Standardised API error response schemas."""

from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    """Structured detail for a validation or processing error."""

    field: str | None = Field(default=None, description="Request field associated with the error.")
    message: str = Field(..., description="Human-readable error explanation.")


class ErrorResponse(BaseModel):
    """Consistent JSON error envelope returned by the API."""

    error: str = Field(..., description="Short machine-readable error code.")
    message: str = Field(..., description="Plain-language description of what went wrong.")
    details: list[ErrorDetail] = Field(default_factory=list)
