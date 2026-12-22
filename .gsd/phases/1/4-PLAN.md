---
phase: 1
plan: 4
wave: 4
depends_on:
  - "1"
  - "2"
  - "3"
files_modified:
  - backend/app/core/errors.py
  - backend/app/services/pipeline.py
  - backend/app/api/__init__.py
  - backend/app/api/v1/__init__.py
  - backend/app/api/v1/health.py
  - backend/app/main.py
  - backend/tests/test_api_foundation.py
autonomous: true
gap_closure: false

must_haves:
  truths:
    - "GET /api/v1/health returns HTTP 200 with service status, active AI mode (configured vs fallback), configured model name, web_risk_enabled=false, and stateless metadata without exposing any API secrets"
    - "Normalized API error handlers convert RequestValidationError (422), HTTP/AppError (e.g. 404, 413, 422), and unexpected exceptions (500) into consistent ErrorEnvelope JSON without raw stack traces or PII leaks"
    - "Shared stateless analysis pipeline orchestrates deterministic scoring, Gemini/fallback explanation, epistemic safety metadata, and external reputation status cleanly for all future Phase 2-3 channels"
    - "Full Phase 1 pytest suite passes cleanly on Windows 11 x64 + Python 3.14.7 with zero regressions and zero raw PII in logs"
  artifacts:
    - "backend/app/core/errors.py defines AppError subclasses and register_exception_handlers(app)"
    - "backend/app/services/pipeline.py exports execute_analysis_pipeline()"
    - "backend/app/api/v1/health.py defines GET /api/v1/health returning HealthResponse"
    - "backend/app/main.py exports create_app() and app"
    - "backend/tests/test_api_foundation.py verifies /api/v1/health, normalized error envelopes, CORS, stateless headers/no-DB policy, zero-PII error logs, and full pipeline execution"
  key_links:
    - "backend/app/main.py wires configure_logging, register_exception_handlers, CORS middleware, and api/v1 router"
    - "backend/app/api/v1/health.py injects Settings via FastAPI Depends(get_settings) for clean env/test overrides"
    - "backend/app/services/pipeline.py ties together evaluate_deterministic_indicators, GeminiExplainerService.explain, default_epistemic_safety, and AnalysisResponse"
---

# Plan 1.4: FastAPI Skeleton, `/api/v1/health`, Normalized Error Handling & Phase 1 Integration Tests

## Objective
Assemble the unified stateless FastAPI application (`create_app()`), `/api/v1/health` endpoint, normalized API error handlers, ephemeral request-ID middleware, and the shared `execute_analysis_pipeline()` orchestrator that Phase 2 and Phase 3 channel analyzers will invoke. Validate the complete Phase 1 foundation end-to-end with FastAPI `TestClient` integration and security-hygiene tests.

## Context
Load these files for context:
- `.gsd/SPEC.md`
- `.gsd/ROADMAP.md` (Phase 1 deliverables and acceptance criteria)
- `.gsd/REQUIREMENTS.md` (`REQ-01`, `REQ-02`, `REQ-03`, `NFR-01`, `NFR-02`, `NFR-04`, `NFR-05`, `CON-02`)
- `docs/API_AND_SCORING_CONTRACT.md`
- `backend/app/core/config.py`
- `backend/app/core/logging.py`
- `backend/app/schemas/analysis.py`
- `backend/app/schemas/errors.py`
- `backend/app/services/scoring.py`
- `backend/app/services/gemini_explainer.py`

## Tasks

<task type="auto">
  <name>Implement normalized API error handling and unified stateless analysis pipeline orchestrator</name>
  <files>
    backend/app/core/errors.py
    backend/app/services/pipeline.py
  </files>
  <action>
    Implement normalized error classes/handlers in `backend/app/core/errors.py` and the shared analysis orchestrator in `backend/app/services/pipeline.py`.

    Steps:
    1. In `backend/app/core/errors.py`:
       - Define `AppError(Exception)` carrying `status_code: int`, `code: str`, `message: str`, `details: list[ErrorDetail] | None = None`.
       - Subclasses: `InvalidInputError` (`422`, `"INVALID_INPUT"`), `PayloadTooLargeError` (`413`, `"PAYLOAD_TOO_LARGE"`), `UnsupportedMediaError` (`422`, `"UNSUPPORTED_MEDIA_TYPE"`).
       - Define `register_exception_handlers(app: FastAPI) -> None` registering handlers for:
         - `AppError`: returns `JSONResponse(status_code=exc.status_code, content=ErrorEnvelope(...).model_dump())` using `request.state.request_id` (falling back to generated UUID if missing).
         - `RequestValidationError`: returns HTTP `422`, `code="VALIDATION_ERROR"`, `message="Request validation failed."`, sanitizing `exc.errors()` into `ErrorDetail(field=..., issue=...)` WITHOUT reflecting raw user-submitted input values (`loc` + `msg` only, explicitly excluding `input` value so raw PII in invalid payloads is never echoed or logged!).
         - `StarletteHTTPException`: maps `404` -> `"NOT_FOUND"`, `405` -> `"METHOD_NOT_ALLOWED"`, `413` -> `"PAYLOAD_TOO_LARGE"`, etc. into normalized `ErrorEnvelope`.
         - `Exception` (catch-all): logs sanitized error type/request_id via `redact_sensitive_text(str(exc))` (NEVER raw stack/PII in response), returns HTTP `500`, `code="INTERNAL_ERROR"`, `message="An internal error occurred while processing the request."`.
    2. In `backend/app/services/pipeline.py`:
       - Implement `async def execute_analysis_pipeline(...) -> AnalysisResponse`:
         - Accepts `channel: ScanChannel`, `indicators: Sequence[Indicator]`, `sanitized_context: str`, `explainer: GeminiExplainerService`, `request_id: str | None = None`, `external_reputation: ExternalReputationStatus | None = None`, `extracted_artifacts: dict[str, Any] | None = None`, `limitations: list[str] | None = None`.
         - Calls `assessment = evaluate_deterministic_indicators(indicators)`.
         - Calls `ai_result = await explainer.explain(channel=channel, sanitized_context=sanitized_context, assessment=assessment)`.
         - Builds `AnalysisResponse` with `request_id` (ephemeral `uuid4().hex`), `stateless=True`, `retention_policy="zero_retention_in_memory"`, `verified_indicators=assessment.indicators`, `deterministic_assessment=assessment`, `risk_score=ai_result.risk_score`, `risk_level=ai_result.risk_level`, `score_metadata=default_score_metadata()`, `explanation=ai_result.explanation`, `epistemic_safety=default_epistemic_safety(limitations)`, `external_reputation=external_reputation or ExternalReputationStatus()`, and `extracted_artifacts=extracted_artifacts or {}`.

    AVOID: Including `err["input"]` in `RequestValidationError` `ErrorDetail` responses because user submissions may contain phone numbers, VPAs, or malicious URLs.
    AVOID: Writing any DB session, disk file, or in-memory scan-history cache inside `pipeline.py`.
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -c "import asyncio; from app.core.config import Settings; from app.schemas import ScanChannel, Indicator, IndicatorSeverity; from app.services.gemini_explainer import GeminiExplainerService; from app.services.pipeline import execute_analysis_pipeline; resp = asyncio.run(execute_analysis_pipeline(ScanChannel.URL, [Indicator(id='IND_HOMOGRAPH', category='url', severity=IndicatorSeverity.CRITICAL, title='Homograph', evidence_snippet='xn--sbi', rule_explanation='IDN homograph')], 'Check URL', GeminiExplainerService(Settings(_env_file=None)))); assert resp.risk_level == 'Critical' and resp.stateless is True; print('PIPELINE_OK')"; if ($LASTEXITCODE -ne 0) { throw "Pipeline check failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    Normalized `AppError`/FastAPI exception handlers exclude raw inputs and stack traces, and `execute_analysis_pipeline` returns a valid stateless `AnalysisResponse` preserving deterministic findings.
  </done>
</task>

<task type="auto">
  <name>Implement /api/v1/health endpoint and FastAPI application factory with CORS and ephemeral request IDs</name>
  <files>
    backend/app/api/__init__.py
    backend/app/api/v1/__init__.py
    backend/app/api/v1/health.py
    backend/app/main.py
  </files>
  <action>
    Create the versioned API router (`GET /api/v1/health`) and FastAPI app factory `create_app()` in `backend/app/main.py`.

    Steps:
    1. Create `backend/app/api/__init__.py` and `backend/app/api/v1/__init__.py` assembling `api_v1_router = APIRouter(prefix="/api/v1")` and including `health.router`.
    2. Create `backend/app/api/v1/health.py`:
       - `GET /health` (mounted at `/api/v1/health`) returning `HealthResponse` (`status_code=200`).
       - Uses `settings: Settings = Depends(get_settings)`.
       - Returns `HealthResponse(version=settings.app_version, ai_mode=settings.ai_mode, gemini_model=settings.gemini_model, web_risk_enabled=settings.enable_web_risk)`.
       - Ensure NO secret values (`gemini_api_key`, `web_risk_api_key`) are ever included in `HealthResponse`.
    3. Create `backend/app/main.py`:
       - `create_app(settings_override: Settings | None = None) -> FastAPI`:
         - Resolves `settings = settings_override or get_settings()`.
         - Calls `configure_logging(settings.log_level)`.
         - Initializes `FastAPI(title=settings.app_name, version=settings.app_version, docs_url="/docs", openapi_url="/openapi.json")`.
         - If `settings_override` is given, sets `app.dependency_overrides[get_settings] = lambda: settings_override`.
         - Adds `CORSMiddleware` using `settings.cors_origins`, `allow_credentials=False` (stateless, no auth cookies), `allow_methods=["GET", "POST", "OPTIONS"]`, `allow_headers=["Content-Type", "X-Request-ID"]`.
         - Adds lightweight `@app.middleware("http")` assigning an ephemeral `request.state.request_id = str(uuid.uuid4())` and setting `X-Request-ID` + `Cache-Control: no-store` response headers (enforcing stateless non-caching of responses; NEVER reads or logs `request.body()`!).
         - Calls `register_exception_handlers(app)` and `app.include_router(api_v1_router)`.
       - Instantiate module-level `app = create_app()` for `uvicorn app.main:app`.

    AVOID: Setting `allow_credentials=True` with wildcard origins or logging request bodies/query parameters in HTTP middleware.
    AVOID: Initializing persistent DB connections or background scan-storage state in `create_app()`.
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -c "from fastapi.testclient import TestClient; from app.main import create_app; from app.core.config import Settings; c = TestClient(create_app(Settings(_env_file=None))); r = c.get('/api/v1/health'); assert r.status_code == 200; d = r.json(); assert d['ai_mode'] == 'fallback' and d['gemini_model'] == 'gemini-3.8-flash' and d['web_risk_enabled'] is False; print('HEALTH_OK')"; if ($LASTEXITCODE -ne 0) { throw "Health check failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    `GET /api/v1/health` returns HTTP 200 with exact `HealthResponse`, `Cache-Control: no-store`, `X-Request-ID`, and CORS configured cleanly without any persistence or secret leakage.
  </done>
</task>

<task type="auto">
  <name>Write FastAPI integration & security-hygiene tests and verify complete Phase 1 pytest suite</name>
  <files>
    backend/tests/test_api_foundation.py
  </files>
  <action>
    Write integration and security-hygiene tests in `backend/tests/test_api_foundation.py`, then run the full Phase 1 `pytest` suite across all test files.

    Steps:
    1. In `backend/tests/test_api_foundation.py`, test:
       - `GET /api/v1/health` in `fallback` mode (`gemini_api_key=None`): asserts `200`, `ai_mode == "fallback"`, `gemini_model == "gemini-3.8-flash"`, `web_risk_enabled is False`, `stateless_mode is True`, `persistence_enabled is False`, `Cache-Control == "no-store"`, no `Set-Cookie` header.
       - `GET /api/v1/health` in `configured` mode (`gemini_api_key="AIzaDummyKey999999999999"` + `gemini_model="gemini-custom-override"`): asserts `200`, `ai_mode == "configured"`, `gemini_model == "gemini-custom-override"`, and asserts `"AIzaDummyKey999999999999"` does NOT appear anywhere in response text or headers.
       - Unknown endpoint (`GET /api/v1/nonexistent`) returns normalized `404` `ErrorEnvelope` (`error.code == "NOT_FOUND"`, non-empty `error.request_id`).
       - Register a temporary route ONLY on a local test `create_app()` instance inside tests to exercise:
         1. Pydantic `RequestValidationError` (`422` `VALIDATION_ERROR`, verifying raw submitted PII phone/VPA in invalid body is NOT reflected in `error.details`).
         2. `PayloadTooLargeError` (`413` `PAYLOAD_TOO_LARGE`).
         3. Unhandled `RuntimeError("boom for +91 9876543210 and scam@ybl")` (`500` `INTERNAL_ERROR`, verifying client receives generic safe message without stack trace or PII AND `caplog` operational log has phone/VPA redacted!).
       - CORS preflight / `Origin: http://localhost:5173` check on `/api/v1/health` returns `Access-Control-Allow-Origin: http://localhost:5173`.
       - End-to-end `execute_analysis_pipeline()` integration test comparing `gemini_grounded` (with injected mock Gemini client + hallucinated ID stripping + critical preservation) vs `deterministic_fallback` (when `APIError(429)` occurs).
    2. Run the full Phase 1 test suite (`pytest -v -rs`) covering `test_config_and_logging.py`, `test_scoring_and_schemas.py`, `test_gemini_explainer.py`, `test_gemini_compatibility.py`, and `test_api_foundation.py`.

    AVOID: Leaving any test route on production `app.main.app`; only attach test exception/validation routes to an isolated `create_app(...)` instance inside `test_api_foundation.py`.
    AVOID: Silently catching or skipping assertions; only the credential-gated live Gemini test in `test_gemini_compatibility.py` may skip when `GEMINI_API_KEY` is unset (and `-rs` prints its documented reason).
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -m pytest -v -rs; if ($LASTEXITCODE -ne 0) { throw "Full Phase 1 test suite failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    Every test file in `backend/tests/` runs cleanly on Windows 11 x64 + Python 3.14.7 with 0 failures, 0 errors, and only the explicitly justified credential-gated live Gemini test skipped (if `GEMINI_API_KEY` is unset).
  </done>
</task>

## Must-Haves
After all tasks complete, verify:
- [ ] `GET /api/v1/health` reports service health, `ai_mode` (`configured` vs `fallback`), `gemini_model`, `web_risk_enabled=false`, and `stateless_mode=true` with zero secrets exposed.
- [ ] Normalized error handlers return `ErrorEnvelope` for `422`, `404`, `413`, and `500` without leaking raw input PII or tracebacks.
- [ ] `execute_analysis_pipeline` wires deterministic scoring, Gemini grounding/fallback, and epistemic safety into a complete stateless `AnalysisResponse`.
- [ ] Complete Phase 1 `pytest -v -rs` suite passes on Windows 11 x64 / Python 3.14.7.

## Success Criteria
- [ ] All tasks verified passing on Windows 11 / PowerShell 5.1 / Python 3.14.7
- [ ] Must-haves confirmed
- [ ] Zero regressions across all Phase 1 tests
