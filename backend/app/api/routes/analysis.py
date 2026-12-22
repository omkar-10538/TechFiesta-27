"""Analysis API routes."""

from fastapi import APIRouter, File, UploadFile
from fastapi.responses import JSONResponse

from app.core.logging import get_logger
from app.schemas.analysis import (
    AnalysisResponse,
    InvestmentAnalysisRequest,
    MessageAnalysisRequest,
    PhoneAnalysisRequest,
    UpiAnalysisRequest,
    UrlAnalysisRequest,
)
from app.schemas.errors import ErrorResponse
from app.services.gemini_explainer import enrich_with_gemini_explanation
from app.services.investment_analysis import analyze_investment
from app.services.message_analysis import analyze_message
from app.services.phone_analysis import analyze_phone
from app.services.qr_analysis import (
    MAX_QR_IMAGE_BYTES,
    QrProcessingError,
    analyze_qr_image,
    analyze_upi,
)
from app.services.url_analysis import analyze_url

router = APIRouter(prefix="/analyze", tags=["analysis"])
logger = get_logger("api.analysis")


@router.post(
    "/message",
    response_model=AnalysisResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request payload."},
        422: {"model": ErrorResponse, "description": "Validation error."},
        500: {"model": ErrorResponse, "description": "Internal analysis error."},
    },
    summary="Analyze an SMS or WhatsApp message for scam indicators",
)
async def analyze_message_endpoint(payload: MessageAnalysisRequest) -> AnalysisResponse:
    """Run deterministic offline analysis on the submitted message text.

    Privacy guarantee: raw message content is processed strictly in memory and
    is never persisted or written to application logs.
    """
    result = analyze_message(payload.message, channel=payload.channel)
    result = await enrich_with_gemini_explanation("message", result)
    logger.info(
        "message_analyzed method=%s risk_level=%s risk_score=%d indicators=%d",
        result.analysis_method,
        result.risk_level.value,
        result.risk_score,
        len(result.indicators),
    )
    return result


@router.post(
    "/url",
    response_model=AnalysisResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request payload."},
        422: {"model": ErrorResponse, "description": "Validation error."},
        500: {"model": ErrorResponse, "description": "Internal analysis error."},
    },
    summary="Analyze a website URL offline for phishing and structural risk indicators",
)
async def analyze_url_endpoint(payload: UrlAnalysisRequest) -> AnalysisResponse:
    """Run deterministic offline analysis on the submitted URL.

    Safety guarantee: ScamShield never visits, crawls, resolves DNS for, or
    logs the submitted URL or its query parameter values.
    """
    result = analyze_url(payload.url)
    result = await enrich_with_gemini_explanation("url", result)
    logger.info(
        "url_analyzed method=%s risk_level=%s risk_score=%d indicators=%d",
        result.analysis_method,
        result.risk_level.value,
        result.risk_score,
        len(result.indicators),
    )
    return result


@router.post(
    "/upi",
    response_model=AnalysisResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request payload."},
        422: {"model": ErrorResponse, "description": "Validation error."},
        500: {"model": ErrorResponse, "description": "Internal analysis error."},
    },
    summary="Analyze a UPI payment URI or VPA for suspicious indicators",
)
async def analyze_upi_endpoint(payload: UpiAnalysisRequest) -> AnalysisResponse:
    """Run deterministic offline analysis on the submitted UPI URI or VPA.

    Privacy & epistemic guarantee: raw UPI IDs and notes are never logged, and
    ScamShield does not claim to verify real-world VPA ownership.
    """
    result = analyze_upi(payload.uri)
    result = await enrich_with_gemini_explanation("upi", result)
    logger.info(
        "upi_analyzed method=%s risk_level=%s risk_score=%d indicators=%d",
        result.analysis_method,
        result.risk_level.value,
        result.risk_score,
        len(result.indicators),
    )
    return result


@router.post(
    "/qr",
    response_model=AnalysisResponse,
    responses={
        413: {"model": ErrorResponse, "description": "Image exceeds maximum upload size (5 MB)."},
        415: {"model": ErrorResponse, "description": "Unsupported image format (PNG/JPEG only)."},
        422: {"model": ErrorResponse, "description": "Invalid or unreadable QR image."},
        500: {"model": ErrorResponse, "description": "Internal analysis error."},
    },
    summary="Decode a PNG/JPEG QR image in memory and analyze its payload",
)
async def analyze_qr_endpoint(
    file: UploadFile = File(..., description="PNG or JPEG image containing a QR code."),
) -> AnalysisResponse | JSONResponse:
    """Decode and inspect a QR code image strictly in memory.

    Uploaded image bytes are discarded immediately after decoding and are never
    written to disk or logged. Decoded URLs are never visited or opened.
    """
    try:
        image_bytes = await file.read(MAX_QR_IMAGE_BYTES + 1)
    finally:
        await file.close()

    try:
        result = analyze_qr_image(image_bytes)
    except QrProcessingError as exc:
        logger.info("qr_rejected code=%s status=%d", exc.code, exc.status_code)
        body = ErrorResponse(error=exc.code, message=exc.message)
        return JSONResponse(status_code=exc.status_code, content=body.model_dump())

    result = await enrich_with_gemini_explanation("qr", result)
    content_type = result.qr_metadata.content_type if result.qr_metadata else "unknown"
    logger.info(
        "qr_analyzed method=%s content_type=%s risk_level=%s risk_score=%d indicators=%d",
        result.analysis_method,
        content_type,
        result.risk_level.value,
        result.risk_score,
        len(result.indicators),
    )
    return result


@router.post(
    "/phone",
    response_model=AnalysisResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request payload."},
        422: {"model": ErrorResponse, "description": "Validation error."},
        500: {"model": ErrorResponse, "description": "Internal analysis error."},
    },
    summary="Analyze a phone number and caller behaviour offline",
)
async def analyze_phone_endpoint(payload: PhoneAnalysisRequest) -> AnalysisResponse:
    """Run deterministic offline analysis on a phone number and caller description.

    Privacy & epistemic guarantee: raw phone numbers and caller descriptions are
    processed strictly in memory and never logged. Unfamiliar numbers are never
    classified as fraudulent solely due to unfamiliarity.
    """
    result = analyze_phone(
        phone_number=payload.phone_number,
        country_code=payload.country_code,
        caller_description=payload.caller_description,
    )
    result = await enrich_with_gemini_explanation("phone", result)
    region = result.phone_metadata.region_code if result.phone_metadata else None
    is_valid = result.phone_metadata.is_valid_number if result.phone_metadata else False
    logger.info(
        "phone_analyzed method=%s region=%s is_valid=%s risk_level=%s risk_score=%d indicators=%d",
        result.analysis_method,
        region or "unknown",
        is_valid,
        result.risk_level.value,
        result.risk_score,
        len(result.indicators),
    )
    return result


@router.post(
    "/investment",
    response_model=AnalysisResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request payload."},
        422: {"model": ErrorResponse, "description": "Validation error."},
        500: {"model": ErrorResponse, "description": "Internal analysis error."},
    },
    summary="Analyze an investment offer offline for scam indicators",
)
async def analyze_investment_endpoint(payload: InvestmentAnalysisRequest) -> AnalysisResponse:
    """Run deterministic offline analysis on an investment offer or pitch.

    Privacy guarantee: raw offer text, platform, and company names are processed
    strictly in memory and never persisted or logged.
    """
    result = analyze_investment(
        investment_offer=payload.investment_offer,
        platform=payload.platform,
        claimed_company=payload.claimed_company,
    )
    result = await enrich_with_gemini_explanation("investment", result)
    logger.info(
        "investment_analyzed method=%s risk_level=%s risk_score=%d indicators=%d",
        result.analysis_method,
        result.risk_level.value,
        result.risk_score,
        len(result.indicators),
    )
    return result
