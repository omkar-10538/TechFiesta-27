---
phase: 1
plan: 3
wave: 3
depends_on:
  - "1"
  - "2"
files_modified:
  - backend/app/services/gemini_explainer.py
  - backend/tests/test_gemini_explainer.py
  - backend/tests/test_gemini_compatibility.py
autonomous: true
gap_closure: false

must_haves:
  truths:
    - "GeminiExplainerService uses the official google-genai SDK (not deprecated google-generativeai) with configurable GEMINI_MODEL defaulting to gemini-3.8-flash and Pydantic response_schema"
    - "Backend verifies cited_indicator_ids against deterministic Indicator[] IDs, strips hallucinated IDs, masks sensitive prompt inputs, and never lets Gemini downgrade deterministic findings"
    - "Deterministic fallback activates cleanly on missing GEMINI_API_KEY, APIError(429), APIError(404), TimeoutError, and invalid JSON/Pydantic schema responses"
    - "google-genai structured output compatibility is empirically tested offline, and live model check executes when GEMINI_API_KEY is configured or skips with documented justification"
  artifacts:
    - "backend/app/services/gemini_explainer.py exports GeminiExplainerService and GeminiExplanationResult"
    - "backend/tests/test_gemini_explainer.py covers grounded synthesis, hallucinated ID stripping, critical non-downgrade, prompt PII masking, and all fallback triggers"
    - "backend/tests/test_gemini_compatibility.py verifies real google.genai SDK signatures/schema export offline and optional live GEMINI_MODEL probe"
  key_links:
    - "backend/app/services/gemini_explainer.py uses Settings from app.core.config, sanitize_prompt_input/redact_sensitive_text from app.core.logging, and reconcile_ai_explanation/build_deterministic_fallback_explanation from app.services.scoring"
---

# Plan 1.3: Evidence-Grounded Gemini Explainer Service & Deterministic Fallback

## Objective
Implement `GeminiExplainerService` using the official `google-genai` SDK (`GEMINI_MODEL` defaulting to `gemini-3.8-flash`), Pydantic v2 `response_schema` parsing, bounded timeouts/retries, prompt PII masking, server-side `cited_indicator_ids` grounding verification, and automatic deterministic fallback. Prove SDK compatibility and every failure/fallback path with rigorous offline unit tests plus a justified optional live-API smoke test.

## Context
Load these files for context:
- `.gsd/SPEC.md`
- `.gsd/REQUIREMENTS.md` (`REQ-02`, `REQ-03`, `NFR-02`, `NFR-04`)
- `.gsd/RESEARCH.md` (Gemini API `google-genai` section)
- `backend/app/core/config.py`
- `backend/app/core/logging.py`
- `backend/app/schemas/analysis.py`
- `backend/app/services/scoring.py`

## Tasks

<task type="auto">
  <name>Implement GeminiExplainerService with google-genai structured output and automatic deterministic fallback</name>
  <files>
    backend/app/services/gemini_explainer.py
  </files>
  <action>
    Implement `GeminiExplainerService` in `backend/app/services/gemini_explainer.py` using the official `google-genai` SDK.

    Steps:
    1. First inspect the installed `google.genai` types (`types.HttpOptions`, `types.HttpRetryOptions`, `types.GenerateContentConfig`, `errors.APIError`, `genai.Client.aio`) in `.venv` using python `-c "import inspect, ..."` so timeout units (ms vs s) and `APIError` attributes match the installed `google-genai` version accurately.
    2. Define `GeminiExplanationResult(NamedTuple/dataclass)`: `risk_score: int`, `risk_level: RiskLevel`, `explanation: ExplanationPayload`.
    3. Build `GeminiExplainerService`:
       - `__init__(self, settings: Settings, client: genai.Client | None = None)`: stores `settings` and lazy/injected `genai.Client` configured ONLY when `settings.has_gemini_api_key` is True (unless an injected mock client is provided for tests). Configure `types.HttpOptions(timeout=..., retry_options=types.HttpRetryOptions(attempts=settings.gemini_max_retry_attempts, initial_delay=0.5, max_delay=2.0, exp_base=2.0, jitter=0.3, http_status_codes=[408, 429, 500, 502, 503, 504]))` using the exact timeout unit verified in Step 1 (e.g., `settings.gemini_timeout_seconds * 1000` if ms).
       - Construct deterministic-grounded system instructions & user prompt:
         - Include ONLY `sanitize_prompt_input(raw_context_summary)` and the Stage 1 deterministic `Indicator[]` list (`id`, `severity`, `category`, `title`, `rule_explanation`).
         - Explicitly instruct Gemini: cite ONLY indicator IDs from the provided list; do NOT claim definitive proof of fraud; explain calmly in plain language; keep uncertainty explicit; tailor actions safely (never invent bank phone numbers; recommend official channels / `1930` / `cybercrime.gov.in` when harm/loss risk is high).
       - Async method `async def explain(self, channel: ScanChannel, sanitized_context: str, assessment: DeterministicAssessment) -> GeminiExplanationResult`:
         - If no injected client and `not self._settings.has_gemini_api_key`: immediately return deterministic fallback (`fallback_reason="missing_api_key"`).
         - Wrap `await asyncio.wait_for(client.aio.models.generate_content(model=self._settings.gemini_model, contents=prompt, config=types.GenerateContentConfig(system_instruction=..., response_mime_type="application/json", response_schema=GeminiAnalysisOutput, temperature=0.2)), timeout=self._settings.gemini_outer_timeout_seconds)`.
         - Validate output defensively:
           1. If `response.parsed` is an instance of `GeminiAnalysisOutput`, use it; else if `isinstance(response.parsed, dict)`, `GeminiAnalysisOutput.model_validate(response.parsed)`; else if `response.text` is non-empty string, `GeminiAnalysisOutput.model_validate_json(response.text)`; else raise `ValueError("Empty Gemini structured response")`.
         - Pass `(assessment, parsed_output)` through `reconcile_ai_explanation(...)` so hallucinated `cited_indicator_ids` are stripped and deterministic findings are preserved without downgrade.
         - Catch exceptions cleanly and map to safe `fallback_reason` codes (logging via redacted logger ONLY — never logging `GEMINI_API_KEY` or raw user submissions):
           - `errors.APIError`: inspect `e.code` (`429` -> `"rate_limited"`, `401`/`403` -> `"invalid_api_key"`, `404` -> `"model_unavailable"`, `5xx` -> `"upstream_unavailable"`, else `"api_error"`).
           - `TimeoutError` / `asyncio.TimeoutError` -> `"timeout"`.
           - `ValidationError` / `ValueError` / `json.JSONDecodeError` -> `"invalid_ai_response"`.
           - Any other unexpected exception -> `"provider_error"`.
         - On any caught failure, build and return deterministic fallback via `build_deterministic_fallback_explanation(assessment, fallback_reason)`.
       - Add async helper `async def probe_model_availability(self) -> dict[str, Any]` (for live verification / health diagnostics if needed) checking `client.aio.models.get(model=self._settings.gemini_model)` cleanly without raising secrets.

    AVOID: Importing `google.generativeai` anywhere.
    AVOID: Passing unsanitized raw user phone numbers, VPAs, or account numbers into the Gemini prompt (`sanitize_prompt_input` must always wrap user-derived text).
    AVOID: Letting any Gemini exception propagate out of `explain()` to break user requests—every provider/schema/network failure MUST resolve gracefully to `deterministic_fallback`.
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -c "import asyncio; from app.core.config import Settings; from app.schemas import ScanChannel; from app.services.scoring import evaluate_deterministic_indicators; from app.services.gemini_explainer import GeminiExplainerService; svc = GeminiExplainerService(Settings(_env_file=None)); res = asyncio.run(svc.explain(ScanChannel.MESSAGE, 'hello', evaluate_deterministic_indicators([]))); assert res.explanation.analysis_mode == 'deterministic_fallback' and res.explanation.fallback_reason == 'missing_api_key'; print('EXPLAINER_INIT_OK')"; if ($LASTEXITCODE -ne 0) { throw "Explainer check failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    `GeminiExplainerService` initializes with `google-genai`, uses `GEMINI_MODEL` (`gemini-3.8-flash` default), enforces prompt sanitization + grounding + non-downgrade, and cleanly returns deterministic fallback when API key is absent.
  </done>
</task>

<task type="auto">
  <name>Write unit tests for Gemini grounding, prompt masking, and all fallback triggers</name>
  <files>
    backend/tests/test_gemini_explainer.py
  </files>
  <action>
    Write comprehensive offline async unit tests in `backend/tests/test_gemini_explainer.py` using mocked `google.genai` responses and real `google.genai.errors.APIError` exceptions.

    Steps:
    1. Test **valid `response.parsed` structured output**:
       - Provide 2 deterministic indicators (`IND_KYC_URGENCY` medium, `IND_UPI_PAY_TRAP` critical -> `base_score=80`, `Critical`).
       - Mock `client.aio.models.generate_content` returning `GeminiAnalysisOutput` citing `["IND_KYC_URGENCY", "IND_HALLUCINATED_123"]` and `contextual_risk_adjustment=-5`.
       - Assert: `analysis_mode == "gemini_grounded"`, `cited_indicator_ids == ["IND_KYC_URGENCY"]`, `stripped_indicator_ids_count == 1`, `risk_score >= 80`, `risk_level == RiskLevel.CRITICAL`, and `ai_contextual_cues` are marked `ai_contextual_unverified`.
    2. Test **JSON fallback parsing (`response.parsed=None`, valid JSON `response.text`)**:
       - Assert `GeminiAnalysisOutput` is parsed cleanly from `response.text`.
    3. Test **prompt PII sanitization**:
       - Capture `contents` passed to mocked `generate_content` when input contains `+91 9876543210`, `scam@ybl`, and `123456789012`.
       - Assert raw phone, VPA, and 12-digit account number do NOT appear in the prompt sent to Gemini.
    4. Test **all mandatory deterministic fallback triggers** (with non-empty `GEMINI_API_KEY` configured on `Settings` except missing-key test):
       - Missing `GEMINI_API_KEY` -> `analysis_mode == "deterministic_fallback"`, `fallback_reason == "missing_api_key"`, `generate_content` not called.
       - `google.genai.errors.APIError` with status `429` -> `analysis_mode == "deterministic_fallback"`, `fallback_reason == "rate_limited"`, deterministic `risk_level` & `base_score` preserved.
       - `google.genai.errors.APIError` with status `404` (e.g. model unavailable) -> `analysis_mode == "deterministic_fallback"`, `fallback_reason == "model_unavailable"`.
       - `TimeoutError` / `asyncio.TimeoutError` (including exceeding `gemini_outer_timeout_seconds=0.05` on a slow coroutine) -> `analysis_mode == "deterministic_fallback"`, `fallback_reason == "timeout"`.
       - Invalid JSON / Pydantic `ValidationError` (`response.parsed=None`, `response.text='{"bad": 123}'`) -> `analysis_mode == "deterministic_fallback"`, `fallback_reason == "invalid_ai_response"`.
    5. Test **`GEMINI_MODEL` override**:
       - Configure `Settings(_env_file=None, gemini_api_key="test-key", gemini_model="gemini-custom-test")` and assert `generate_content` was called with `model="gemini-custom-test"`.
    6. Test **zero secret / PII log leakage** on fallback error logging using `caplog`.

    AVOID: Mocking `APIError` with a generic `Exception`; construct real `google.genai.errors.APIError` instances matching the installed SDK constructor verified in Task 1.
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -m pytest tests/test_gemini_explainer.py -v; if ($LASTEXITCODE -ne 0) { throw "Pytest failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    All tests in `backend/tests/test_gemini_explainer.py` pass with 0 failures and 0 skipped tests, proving grounding, prompt masking, non-downgrade, model override, and every fallback path.
  </done>
</task>

<task type="auto">
  <name>Add google-genai SDK compatibility verification and justified live model smoke check</name>
  <files>
    backend/tests/test_gemini_compatibility.py
  </files>
  <action>
    Create `backend/tests/test_gemini_compatibility.py` to empirically verify `google-genai` SDK compatibility with `GeminiAnalysisOutput` and optionally verify live `GEMINI_MODEL` (`gemini-3.8-flash`) availability when credentials are present.

    Steps:
    1. Add unconditional offline compatibility tests (always run, never skipped):
       - Assert `google.genai.Client`, `types.GenerateContentConfig`, `types.HttpOptions`, `types.HttpRetryOptions`, and `errors.APIError` exist and accept ScamShield's configured parameters (`response_mime_type`, `response_schema`, `system_instruction`, `temperature`, `timeout`, `retry_options`).
       - Instantiate `types.GenerateContentConfig(response_mime_type="application/json", response_schema=GeminiAnalysisOutput, temperature=0.2)` and assert no schema-translation errors occur on the installed `google-genai` SDK.
       - Verify `GeminiExplainerService` builds `genai.Client` cleanly with a dummy key and default `gemini-3.8-flash` model without network I/O at init time.
    2. Add live API smoke test marked `@pytest.mark.live_gemini` and guarded with:
       `@pytest.mark.skipif(not os.getenv("GEMINI_API_KEY"), reason="Live Gemini API availability test skipped: GEMINI_API_KEY is not configured in the environment. SDK compatibility and fallback behavior are verified offline in test_gemini_compatibility.py and test_gemini_explainer.py.")`
       - When `GEMINI_API_KEY` IS set, run `probe_model_availability()` and `explain()` with a synthetic benign indicator; assert either `"gemini_grounded"` succeeds with valid schema OR if the configured default `gemini-3.8-flash` returns `404` on the key's endpoint, fallback activates cleanly and raises a clear informative assertion/note (Wait: carefully distinguish unexpected failures vs documenting `gemini-3.8-flash` availability—if `GEMINI_API_KEY` is set, check `probe_model_availability()` and assert exact observed result cleanly without silently ignoring failures!).

    AVOID: Silently catching/passing exceptions in tests or skipping without an explicit documented reason string.
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -m pytest tests/test_gemini_compatibility.py -v -rs; if ($LASTEXITCODE -ne 0) { throw "Pytest failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    Offline `google-genai` SDK & `GeminiAnalysisOutput` structured-schema compatibility assertions pass unconditionally; the live `GEMINI_MODEL` smoke test either passes against live API (when `GEMINI_API_KEY` is set) or reports its documented skip justification cleanly via `-rs`.
  </done>
</task>

## Must-Haves
After all tasks complete, verify:
- [ ] `GeminiExplainerService` uses `google-genai` (never `google-generativeai`), honors `GEMINI_MODEL` env override (default `gemini-3.8-flash`), and masks sensitive prompt tokens.
- [ ] Grounding validation strips hallucinated `cited_indicator_ids` and preserves deterministic `Critical`/`High` findings without downgrade.
- [ ] Deterministic fallback activates cleanly on missing key, `APIError(429)`, `APIError(404)`, timeout, and invalid JSON/schema output.
- [ ] `google-genai` SDK structured output compatibility is verified by tests, with live test skip strictly limited to missing credentials and explicitly justified.

## Success Criteria
- [ ] All tasks verified passing on Windows 11 / PowerShell 5.1 / Python 3.14.7
- [ ] Must-haves confirmed
- [ ] Zero regressions in prior Phase 1 test suites
