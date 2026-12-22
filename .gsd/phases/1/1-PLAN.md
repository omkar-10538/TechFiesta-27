---
phase: 1
plan: 1
wave: 1
depends_on: []
files_modified:
  - .gitignore
  - backend/requirements.txt
  - backend/requirements-optional.txt
  - backend/.env.example
  - backend/pytest.ini
  - backend/app/__init__.py
  - backend/app/core/__init__.py
  - backend/app/core/config.py
  - backend/app/core/logging.py
  - backend/tests/test_config_and_logging.py
autonomous: true
gap_closure: false

must_haves:
  truths:
    - "Python 3.14.7 virtual environment installs all core backend dependencies cleanly on Windows 11 x64 without compilation failures"
    - "Settings load GEMINI_API_KEY, GEMINI_MODEL (defaulting to gemini-3.8-flash), and ENABLE_WEB_RISK (defaulting to false) strictly server-side without exposing secrets in repr or serialized payloads"
    - "Operational logging filter and redaction helpers mask Indian phone numbers, UPI VPAs/emails, URLs, and API secrets so raw PII never appears in logs"
  artifacts:
    - ".gitignore ignores .env, backend/.venv, __pycache__, and build outputs"
    - "backend/requirements.txt and backend/requirements-optional.txt match Windows 11 + Python 3.14 researched constraints"
    - "backend/app/core/config.py exports Settings and get_settings()"
    - "backend/app/core/logging.py exports PIIRedactingFilter, redact_sensitive_text, sanitize_prompt_input, and configure_logging()"
    - "backend/tests/test_config_and_logging.py passes with assertions for env defaults, overrides, secret masking, and log redaction"
  key_links:
    - "backend/app/core/logging.py reads log level from backend/app/core/config.py Settings"
    - "backend/pytest.ini sets pythonpath = . and testpaths = tests for Windows PowerShell 5.1 pytest execution"
---

# Plan 1.1: Backend Skeleton, Python 3.14 Environment, Config & Zero-PII Logging

## Objective
Establish the Windows 11 x64 + Python 3.14.7 `backend/` project skeleton, dependency manifests, `.env.example`, `pydantic-settings` configuration (`GEMINI_MODEL` defaulting to `gemini-3.8-flash`, `ENABLE_WEB_RISK=false`), and a zero-PII redacting logging + prompt-sanitization module. This provides the secure, stateless foundation required by all Phase 1 schemas, AI services, and Phase 2–3 channel analyzers.

## Context
Load these files for context:
- `.gsd/SPEC.md`
- `.gsd/REQUIREMENTS.md` (`REQ-01`, `NFR-01`, `NFR-02`, `CON-01`, `CON-04`)
- `.gsd/RESEARCH.md` (Recommended Dependencies, Security & Failure-Handling Summary)

## Tasks

<task type="auto">
  <name>Create backend skeleton, dependency manifests, and verify Python 3.14.7 venv wheel installation</name>
  <files>
    .gitignore
    backend/requirements.txt
    backend/requirements-optional.txt
    backend/.env.example
    backend/pytest.ini
    backend/app/__init__.py
    backend/app/core/__init__.py
  </files>
  <action>
    Create the repository hygiene file, backend dependency manifests, environment template, pytest configuration, and package structure, then provision and verify `backend\.venv` with `C:\Python314\python.exe`.

    Steps:
    1. Create root `.gitignore` ignoring `.env`, `.env.*` (except `!.env.example` and `!backend/.env.example`), `backend/.venv/`, `.venv/`, `__pycache__/`, `*.pyc`, `.pytest_cache/`, `dist/`, `node_modules/`, and any accidental `*.db` / `*.sqlite*` files.
    2. Create `backend/requirements.txt` with the exact Python 3.14-compatible constraints from `.gsd/RESEARCH.md`:
       - `fastapi>=0.115,<1.0`
       - `uvicorn[standard]>=0.32`
       - `pydantic>=2.10,<3.0`
       - `pydantic-settings>=2.6`
       - `python-multipart>=0.0.18`
       - `google-genai>=1.0`
       - `zxing-cpp>=3.1.1`
       - `pillow>=11.0`
       - `tldextract>=5.1`
       - `idna>=3.10`
       - `rapidfuzz>=3.10`
       - `phonenumbers>=8.13`
       - `httpx>=0.28`
       - `pytest>=8.3`
       - `pytest-asyncio>=0.24`
    3. Create `backend/requirements-optional.txt` containing `opencv-python-headless>=4.12` (commented as optional Phase 3 secondary QR fallback only).
    4. Create `backend/.env.example` documenting `GEMINI_API_KEY=`, `GEMINI_MODEL=gemini-3.8-flash`, `ENABLE_WEB_RISK=false`, `WEB_RISK_API_KEY=`, `CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173`, `GEMINI_TIMEOUT_SECONDS=15`, `GEMINI_OUTER_TIMEOUT_SECONDS=18.0`, and `LOG_LEVEL=INFO`.
    5. Create `backend/pytest.ini` with `pythonpath = .`, `testpaths = tests`, `asyncio_mode = auto`, and marker `live_gemini: live Gemini API smoke check (requires GEMINI_API_KEY)`.
    6. Create empty/docstring `backend/app/__init__.py` and `backend/app/core/__init__.py`.
    7. Run `C:\Python314\python.exe -m venv backend\.venv`, upgrade pip inside `backend\.venv`, and install `backend\requirements.txt`.

    AVOID: Including `google-generativeai` (EOL Nov 2025) or `pyzbar` (Windows DLL friction) in `requirements.txt` because `RESEARCH.md` explicitly rejected both.
    AVOID: Creating `backend/tests/__init__.py` because pytest with `pythonpath = .` works cleanly without test package shadowing.
    USE: `C:\Python314\python.exe` and PowerShell 5.1-safe commands (semicolons/error checks, no `&&`).
  </action>
  <verify>
    Run in Windows PowerShell 5.1 from workspace root:
    `C:\Python314\python.exe --version; if ($LASTEXITCODE -ne 0) { throw "Python 3.14 missing" }; backend\.venv\Scripts\python.exe -c "import fastapi, uvicorn, pydantic, pydantic_settings, google.genai, zxingcpp, PIL, tldextract, idna, rapidfuzz, phonenumbers, httpx, pytest; from fastapi.dependencies.utils import ensure_multipart_is_installed; ensure_multipart_is_installed(); print('ALL_IMPORTS_OK')"; if ($LASTEXITCODE -ne 0) { throw "Import check failed" }`
  </verify>
  <done>
    `backend\.venv` exists on Python 3.14.7, all 14 core packages install cleanly with `win_amd64`/pure-Python wheels, and the import check prints `ALL_IMPORTS_OK` with exit code 0.
  </done>
</task>

<task type="auto">
  <name>Implement pydantic-settings backend configuration with secret isolation</name>
  <files>
    backend/app/core/config.py
  </files>
  <action>
    Implement server-side configuration in `backend/app/core/config.py` using `pydantic-settings` `BaseSettings` and `pydantic.SecretStr`.

    Steps:
    1. Define `Settings(BaseSettings)` with `SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore", case_sensitive=False)`.
    2. Include fields:
       - `app_name: str = "ScamShield API"`
       - `app_version: str = "0.1.0"`
       - `environment: str = "development"`
       - `log_level: str = "INFO"`
       - `gemini_api_key: SecretStr | None = None`
       - `gemini_model: str = "gemini-3.8-flash"`
       - `gemini_timeout_seconds: int = 15` (validated >= 1, <= 60)
       - `gemini_outer_timeout_seconds: float = 18.0` (validated >= 1.0, <= 65.0)
       - `gemini_max_retry_attempts: int = 2` (validated >= 1, <= 5)
       - `enable_web_risk: bool = False`
       - `web_risk_api_key: SecretStr | None = None`
       - `cors_origins: list[str] | str = ["http://localhost:5173", "http://127.0.0.1:5173"]` (add `@field_validator("cors_origins", mode="before")` supporting comma-separated env strings or JSON lists).
    3. Add helper properties/methods:
       - `has_gemini_api_key -> bool`: returns `True` iff `gemini_api_key` is not `None` and `gemini_api_key.get_secret_value().strip()` is non-empty.
       - `ai_mode -> Literal["configured", "fallback"]`: returns `"configured"` when `has_gemini_api_key` is True, else `"fallback"`.
       - `is_web_risk_ready -> bool`: returns `enable_web_risk` and non-empty `web_risk_api_key`.
       - `safe_public_summary() -> dict[str, Any]`: returns non-secret config info (`app_version`, `ai_mode`, `gemini_model`, `web_risk_enabled`) for health/diagnostics.
    4. Export `@lru_cache(maxsize=1)` `get_settings() -> Settings`.

    AVOID: Storing `gemini_api_key` or `web_risk_api_key` as plain `str` without `SecretStr`, or reading `VITE_*` env vars, because secrets must never leak into logs, tracebacks, or frontend configs.
    AVOID: Making `.env` existence mandatory (`env_file=".env"` in `pydantic-settings` gracefully ignores missing `.env`, so do NOT error if `.env` does not exist).
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -c "from app.core.config import Settings; s = Settings(_env_file=None, gemini_api_key='AIzaTestSecret1234567890'); assert s.gemini_model == 'gemini-3.8-flash'; assert s.enable_web_risk is False; assert s.ai_mode == 'configured'; assert 'AIzaTestSecret1234567890' not in repr(s); assert 'AIzaTestSecret1234567890' not in str(s.safe_public_summary()); print('CONFIG_OK')"; if ($LASTEXITCODE -ne 0) { throw "Config verification failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    `Settings` defaults `gemini_model` to `gemini-3.8-flash` and `enable_web_risk` to `False`, switches cleanly via env overrides, and never exposes `SecretStr` secret values in `repr(s)` or `safe_public_summary()`.
  </done>
</task>

<task type="auto">
  <name>Implement zero-PII redacting logger, prompt sanitizer, and unit tests</name>
  <files>
    backend/app/core/logging.py
    backend/tests/test_config_and_logging.py
  </files>
  <action>
    Implement operational log redaction and LLM prompt sanitization in `backend/app/core/logging.py`, plus comprehensive unit tests in `backend/tests/test_config_and_logging.py`.

    Steps:
    1. In `backend/app/core/logging.py`:
       - Implement regex-based `redact_sensitive_text(text: str) -> str` that masks:
         - API keys / Bearer tokens (`AIza[0-9A-Za-z_-]{16,}`, `Bearer\s+\S+`, `key=\S+`) -> `[SECRET_REDACTED]`
         - `upi://...` URIs -> `upi://[UPI_URI_REDACTED]`
         - `https?://...` and `ftp://...` URLs -> `[URL_REDACTED]` (preserving protocol label e.g. `https://[URL_REDACTED]`)
         - UPI VPAs and email addresses (`[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{2,64}`) -> `[IDENTIFIER_REDACTED]` (or partial domain mask like `***@okicici` that strips the entire local username while preserving handle if helpful, ensuring local part is completely gone)
         - Indian and international phone numbers (`(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}`, general `\+\d{8,15}`, and standalone 10-digit Indian mobile numbers) -> `[PHONE_REDACTED]` (or `******` + last 2/4 digits? Prefer `[PHONE_REDACTED]` or `******3210` — note `test` must assert full number/last digits aren't exposed if strict, so `[PHONE_REDACTED]` is even stronger against PII leakage!).
       - Implement `mask_identifier(value: str, visible_tail: int = 2) -> str` for explicit structured masking when formatting diagnostic strings.
       - Implement `sanitize_prompt_input(text: str) -> str` for Stage 2 Gemini prompt construction: masks personal phone numbers, UPI VPAs/emails, 9–18 digit bank/card/account numbers (`\b\d{9,18}\b`), and secrets while keeping natural-language scam phrasing intact for contextual explanation.
       - Implement `PIIRedactingFilter(logging.Filter)` that sanitizes `record.msg` (and stringifies/redacts `record.args` cleanly without mutating unexpected non-string types destructively or crashing on `format()`).
       - Implement `configure_logging(level: str = "INFO") -> logging.Logger` returning a `scamshield` logger with `PIIRedactingFilter` attached cleanly (idempotent handler setup) and attaching the filter to `uvicorn.error` / `uvicorn.access` loggers if present (also advising uvicorn access-log suppression of raw query strings if needed).
    2. In `backend/tests/test_config_and_logging.py`:
       - Test default `Settings(_env_file=None)`: `gemini_model == "gemini-3.8-flash"`, `enable_web_risk is False`, `ai_mode == "fallback"`.
       - Test `GEMINI_MODEL` override via `monkeypatch.setenv`, `CORS_ORIGINS` comma-separated parsing, `gemini_api_key` `SecretStr` isolation (`repr`, `model_dump` safe check, `safe_public_summary`).
       - Test `redact_sensitive_text` against: `+91 9876543210`, `98765-43210`, `ramesh.kumar@okhdfcbank`, `https://sbi-kyc-update.evil.xyz/verify?otp=1234`, `upi://pay?pa=fraud@ybl&am=5000`, and `AIzaSyDummySecretKey1234567890`.
       - Test `PIIRedactingFilter` attached to a `logging.Logger` writing to `io.StringIO` (both `%`-formatted args and f-string messages, plus exception messages) asserting zero raw phone/VPA/URL/secret strings appear in captured log output.
       - Test `sanitize_prompt_input` preserves scam phrasing (`"Urgent KYC update blocked"`) while masking embedded phone numbers, VPAs, and 12-digit account numbers.

    AVOID: Logging raw `request.body()` or raw exceptions containing user inputs anywhere in `logging.py`.
    AVOID: Using fragile `%`-formatting mutations in `PIIRedactingFilter` that break `record.getMessage()` when `record.args` is a tuple or dict—test both `%s` args and direct messages explicitly!
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -m pytest tests/test_config_and_logging.py -v; if ($LASTEXITCODE -ne 0) { throw "Pytest failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    All tests in `backend/tests/test_config_and_logging.py` pass with 0 failures and 0 skipped tests; phone numbers, VPAs, URLs, and API keys are provably masked in captured logger streams.
  </done>
</task>

## Must-Haves
After all tasks complete, verify:
- [ ] `backend\.venv` runs on `Python 3.14.7` and imports all 14 core packages from `backend/requirements.txt` cleanly.
- [ ] `Settings` defaults `GEMINI_MODEL` to `gemini-3.8-flash`, `ENABLE_WEB_RISK` to `False`, and isolates `GEMINI_API_KEY` / `WEB_RISK_API_KEY` via `SecretStr`.
- [ ] `PIIRedactingFilter` and redaction helpers mask phones, UPI VPAs, URLs, and secrets in logs without breaking `logging` formatting.

## Success Criteria
- [ ] All tasks verified passing on Windows 11 / PowerShell 5.1 / Python 3.14.7
- [ ] Must-haves confirmed
- [ ] Zero raw PII or secret leaks in test logs or config summaries
