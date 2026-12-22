"""Common Gemini AI explanation layer for all ScamShield scanners.

Generates plain-language explanations, grounded indicator breakdowns, and
contextual observations strictly from deterministic analysis outputs.

Safety, grounding, and privacy guarantees:
- Never overrides deterministic risk_score, risk_level, indicators, or recommendations.
- Validates every returned indicator_id against verified deterministic indicator IDs.
- Minimizes data sent to Google's Gemini API (omits raw phone numbers, raw UPI IDs,
  and full raw user messages).
- Falls back gracefully on missing keys, invalid credentials, timeouts, HTTP 429,
  service outages, or invalid JSON so scans never fail.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Literal

from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.schemas.analysis import (
    AiExplanation,
    AiIndicatorExplanation,
    AnalysisResponse,
)

ScannerType = Literal["message", "url", "qr", "upi", "phone", "investment"]

logger = get_logger("services.gemini_explainer")

_SYSTEM_INSTRUCTION = """You are ScamShield's explainable AI assistant for users in India.
Your job is to explain deterministic scam-analysis findings in simple, calm, everyday language
(English, and briefly clarifying any Hindi/Hinglish terms if present in the evidence).

STRICT GROUNDING & SAFETY RULES:
1. NEVER invent new detection indicators or new evidence.
2. In "indicator_explanations", ONLY reference exact "indicator_id" values provided in the input.
   If no indicators were provided, return an empty list [] for "indicator_explanations".
3. NEVER claim a phone number is a confirmed scammer, a URL is confirmed malicious, or a
   company is SEBI-registered without authoritative verification.
4. NEVER override, recalculate, or downgrade the deterministic risk_score or risk_level
   (especially CRITICAL results).
5. Put broader possibilities or social-engineering context in "contextual_observations" and
   frame them as possibilities/observations, NOT verified facts.

Return ONLY valid JSON with this exact schema:
{
  "summary_explanation": "string (2-3 clear sentences for ordinary users)",
  "indicator_explanations": [
    {"indicator_id": "exact_id_from_input", "why_suspicious": "simple explanation"}
  ],
  "contextual_observations": ["string (up to 4 contextual observations)"],
  "recommended_actions": ["string (up to 4 practical safety steps)"],
  "uncertainty_and_limitations": "string (1-2 sentences on automated limits and verification)"
}"""


def _build_minimized_payload(
    scanner_type: ScannerType,
    result: AnalysisResponse,
) -> dict[str, Any]:
    """Build a privacy-minimized JSON summary of deterministic findings for Gemini."""
    indicators_payload = [
        {
            "indicator_id": ind.id,
            "category": ind.category,
            "title": ind.title,
            "severity": ind.severity.value,
            "weight": ind.weight,
            "evidence": ind.evidence[:4],
        }
        for ind in result.indicators
    ]

    safe_metadata: dict[str, Any] = {}
    if result.url_metadata is not None:
        safe_metadata["url"] = {
            "scheme": result.url_metadata.scheme,
            "registered_domain": result.url_metadata.registered_domain,
            "subdomain": result.url_metadata.subdomain,
            "has_punycode": bool(result.url_metadata.decoded_hostname),
            "query_param_keys": result.url_metadata.query_param_keys[:10],
            "flags": result.url_metadata.flags,
        }
    if result.qr_metadata is not None:
        safe_metadata["qr"] = {
            "content_type": result.qr_metadata.content_type,
            "image_format": result.qr_metadata.image_format,
            "multiple_codes_detected": result.qr_metadata.multiple_codes_detected,
        }
    if result.upi_metadata is not None:
        # Omit raw payee_vpa / transaction_note to minimize PII sent externally.
        safe_metadata["upi"] = {
            "uri_scheme": result.upi_metadata.uri_scheme,
            "has_payee_vpa": bool(result.upi_metadata.payee_vpa),
            "has_amount": bool(result.upi_metadata.amount),
            "currency": result.upi_metadata.currency,
            "is_valid_structure": result.upi_metadata.is_valid_structure,
        }
    if result.phone_metadata is not None:
        # Omit raw phone number / E.164 to avoid sending personal phone numbers to Gemini.
        safe_metadata["phone"] = {
            "is_valid_number": result.phone_metadata.is_valid_number,
            "region_code": result.phone_metadata.region_code,
            "country_or_region": result.phone_metadata.country_or_region,
            "number_type": result.phone_metadata.number_type,
            "is_indian_number": result.phone_metadata.is_indian_number,
            "is_international": result.phone_metadata.is_international,
        }

    return {
        "scanner_type": scanner_type,
        "risk_score": result.risk_score,
        "risk_level": result.risk_level.value,
        "indicators": indicators_payload,
        "existing_recommendations": result.recommendations[:6],
        "metadata": safe_metadata,
    }


def _unavailable(reason: str, model: str | None = None) -> AiExplanation:
    return AiExplanation(
        status="unavailable",
        model=model,
        unavailable_reason=reason,
        uncertainty_and_limitations=(
            "AI explanation is currently unavailable. The deterministic risk score, "
            "indicators, and safety recommendations above remain fully active."
        ),
    )


def _create_client(api_key: str, timeout_seconds: float) -> genai.Client:
    timeout_ms = max(1000, int(timeout_seconds * 1000))
    return genai.Client(
        api_key=api_key,
        http_options=genai_types.HttpOptions(timeout=timeout_ms),
    )


def verify_configured_model(settings: Settings | None = None) -> bool:
    """Verify via the Google GenAI SDK that the configured Gemini model is reachable."""
    cfg = settings or get_settings()
    api_key = cfg.gemini_api_key.get_secret_value().strip() if cfg.gemini_api_key else ""
    if not api_key:
        return False
    client = _create_client(api_key, cfg.gemini_timeout_seconds)
    model_info = client.models.get(model=cfg.gemini_model.strip())
    return bool(getattr(model_info, "name", None))


def _parse_and_ground_response(
    raw_text: str,
    result: AnalysisResponse,
    model_name: str,
) -> AiExplanation:
    """Parse Gemini JSON output and strictly validate indicator IDs."""
    try:
        parsed = json.loads(raw_text)
    except (json.JSONDecodeError, TypeError):
        logger.warning("gemini_invalid_json model=%s", model_name)
        return _unavailable(
            "AI explanation could not be parsed. Showing deterministic analysis.",
            model=model_name,
        )

    if not isinstance(parsed, dict):
        logger.warning("gemini_non_object_json model=%s", model_name)
        return _unavailable(
            "AI explanation returned an unexpected format. Showing deterministic analysis.",
            model=model_name,
        )

    summary_explanation = str(parsed.get("summary_explanation") or "").strip()
    if not summary_explanation:
        summary_explanation = result.summary

    valid_ids = {ind.id for ind in result.indicators}
    grounded_explanations: list[AiIndicatorExplanation] = []
    seen_ids: set[str] = set()
    dropped_count = 0

    raw_ind_explanations = parsed.get("indicator_explanations")
    if isinstance(raw_ind_explanations, list):
        for item in raw_ind_explanations:
            if not isinstance(item, dict):
                continue
            ind_id = str(item.get("indicator_id") or "").strip()
            why = str(item.get("why_suspicious") or "").strip()
            if not ind_id or not why:
                continue
            if ind_id not in valid_ids:
                dropped_count += 1
                continue
            if ind_id in seen_ids:
                continue
            seen_ids.add(ind_id)
            grounded_explanations.append(
                AiIndicatorExplanation(indicator_id=ind_id, why_suspicious=why)
            )

    if dropped_count > 0:
        logger.info("gemini_dropped_unverified_indicators count=%d", dropped_count)

    raw_obs = parsed.get("contextual_observations")
    observations = (
        [str(x).strip() for x in raw_obs if str(x).strip()][:4]
        if isinstance(raw_obs, list)
        else []
    )

    raw_recs = parsed.get("recommended_actions")
    recommendations = (
        [str(x).strip() for x in raw_recs if str(x).strip()][:4]
        if isinstance(raw_recs, list)
        else []
    )

    uncertainty = str(parsed.get("uncertainty_and_limitations") or "").strip()
    if not uncertainty:
        uncertainty = (
            "AI explanations summarize automated indicators and contextual possibilities; "
            "they are not confirmed proof of fraud. Always verify through official channels."
        )

    return AiExplanation(
        status="available",
        model=model_name,
        summary_explanation=summary_explanation,
        indicator_explanations=grounded_explanations,
        contextual_observations=observations,
        recommended_actions=recommendations,
        uncertainty_and_limitations=uncertainty,
    )


def _classify_api_error(exc: genai_errors.APIError, model_name: str) -> AiExplanation:
    code = getattr(exc, "code", None)
    message = str(exc).lower()
    if code in (401, 403) or "api key" in message or "permission" in message or "unauthorized" in message:
        logger.warning("gemini_auth_error code=%s model=%s", code, model_name)
        return _unavailable(
            "Gemini AI credentials are invalid or unauthorized. Showing deterministic analysis.",
            model=model_name,
        )
    if code == 429 or "rate" in message or "quota" in message or "resource_exhausted" in message:
        logger.warning("gemini_rate_limited code=%s model=%s", code, model_name)
        return _unavailable(
            "Gemini AI is temporarily rate-limited. Showing deterministic analysis.",
            model=model_name,
        )
    if code in (404, 500, 502, 503, 504):
        logger.warning("gemini_service_error code=%s model=%s", code, model_name)
        return _unavailable(
            "Gemini AI service or model is temporarily unavailable. Showing deterministic analysis.",
            model=model_name,
        )
    logger.warning("gemini_api_error code=%s model=%s", code, model_name)
    return _unavailable(
        "Gemini AI explanation could not be generated right now. Showing deterministic analysis.",
        model=model_name,
    )


async def generate_gemini_explanation(
    scanner_type: ScannerType,
    result: AnalysisResponse,
    settings: Settings | None = None,
) -> AiExplanation:
    """Generate a grounded Gemini AI explanation or return a safe unavailable fallback."""
    cfg = settings or get_settings()
    model_name = (cfg.gemini_model or "gemini-3.8-flash").strip()
    api_key = cfg.gemini_api_key.get_secret_value().strip() if cfg.gemini_api_key else ""

    if not api_key:
        return _unavailable(
            "Gemini AI explanations are not configured on the server. Showing deterministic analysis.",
            model=model_name,
        )

    minimized = _build_minimized_payload(scanner_type, result)
    prompt = (
        "Explain the following ScamShield deterministic scan findings in JSON:\n"
        + json.dumps(minimized, ensure_ascii=False)
    )

    try:
        client = _create_client(api_key, cfg.gemini_timeout_seconds)
        config = genai_types.GenerateContentConfig(
            system_instruction=_SYSTEM_INSTRUCTION,
            response_mime_type="application/json",
            temperature=0.2,
        )
        response = await asyncio.wait_for(
            client.aio.models.generate_content(
                model=model_name,
                contents=prompt,
                config=config,
            ),
            timeout=cfg.gemini_outer_timeout_seconds,
        )
    except (TimeoutError, asyncio.TimeoutError):
        logger.warning("gemini_timeout scanner=%s model=%s", scanner_type, model_name)
        return _unavailable(
            "Gemini AI explanation timed out. Showing deterministic analysis.",
            model=model_name,
        )
    except genai_errors.APIError as exc:
        return _classify_api_error(exc, model_name)
    except Exception as exc:
        logger.warning(
            "gemini_unexpected_error scanner=%s type=%s",
            scanner_type,
            type(exc).__name__,
        )
        return _unavailable(
            "Gemini AI is currently unavailable. Showing deterministic analysis.",
            model=model_name,
        )

    raw_text = getattr(response, "text", None) or ""
    if not raw_text.strip():
        logger.warning("gemini_empty_response scanner=%s model=%s", scanner_type, model_name)
        return _unavailable(
            "Gemini AI returned an empty response. Showing deterministic analysis.",
            model=model_name,
        )

    explanation = _parse_and_ground_response(raw_text, result, model_name)
    logger.info(
        "gemini_explanation_completed scanner=%s status=%s grounded=%d",
        scanner_type,
        explanation.status,
        len(explanation.indicator_explanations),
    )
    return explanation


async def enrich_with_gemini_explanation(
    scanner_type: ScannerType,
    result: AnalysisResponse,
    settings: Settings | None = None,
) -> AnalysisResponse:
    """Attach ``ai_explanation`` to ``result`` without altering deterministic fields."""
    explanation = await generate_gemini_explanation(
        scanner_type=scanner_type,
        result=result,
        settings=settings,
    )
    return result.model_copy(update={"ai_explanation": explanation})
