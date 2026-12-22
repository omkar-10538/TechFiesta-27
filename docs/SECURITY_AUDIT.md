# ScamShield Security Audit Report

**Scope:** Backend (`backend/app/`) and Frontend (`frontend/src/`)  
**Note:** This report documents security controls verified in code and automated tests. It is not an external security certification.

---

## 1. Secret & Credential Management
- **Backend-only credentials:** `GEMINI_API_KEY` and `WEB_RISK_API_KEY` are loaded exclusively via `pydantic-settings` (`SecretStr | None`) in `backend/app/core/config.py`.
- **Frontend isolation:** Scanning `frontend/src/` confirmed only `VITE_API_BASE_URL` is referenced; no API keys, tokens, or secrets appear in frontend source files or Vite environment variables.

## 2. Privacy & Logging Controls
- **Zero persistent storage:** All five scanners process submissions strictly in memory; there is no database or scan-history persistence.
- **Privacy log filter:** `PrivacyFilter` in `backend/app/core/logging.py` redacts `api_key`/`token`/`secret`/`password`/`authorization` patterns and 6–16 digit numeric sequences. During this audit, `PrivacyFilter` was hardened to sanitize both `record.msg` and string values inside `record.args`.
- **Route logging:** Analysis endpoints log only operational metadata (method, risk level, risk score, indicator count, region/validity flags) and never log raw messages, URLs, UPI VPAs, phone numbers, or investment offers.
- **Gemini data minimization:** `_build_minimized_payload` in `backend/app/services/gemini_explainer.py` omits raw phone numbers (`raw_input`, `e164`, `national_format`, `international_format`), raw UPI VPAs (`payee_vpa`), and full raw user messages.

## 3. File Upload Validation (QR Scanner)
- **In-memory processing:** `POST /api/v1/analyze/qr` reads up to `MAX_QR_IMAGE_BYTES + 1` (5 MB limit) and discards bytes after decoding; images are never written to disk.
- **Format & decompression-bomb protection:** `analyze_qr_image` in `backend/app/services/qr_analysis.py` validates non-empty payload, 5 MB cap (HTTP 413), PNG/JPEG magic bytes (HTTP 415), Pillow `Image.MAX_IMAGE_PIXELS` (`16,000,000` pixels), and `ALLOWED_IMAGE_FORMATS` (`PNG`, `JPEG`).

## 4. Input Validation, CORS & Exception Handling
- **Strict Pydantic schemas:** All request models (`MessageAnalysisRequest`, `UrlAnalysisRequest`, `UpiAnalysisRequest`, `PhoneAnalysisRequest`, `InvestmentAnalysisRequest`) use `ConfigDict(extra="forbid")`, length bounds, control-character rejection, and non-blank validators.
- **CORS:** `CORSMiddleware` in `backend/app/main.py` restricts origins to `settings.cors_origins_list` (default `http://localhost:5173,http://127.0.0.1:5173`), `allow_credentials=False`, `allow_methods=["GET", "POST", "OPTIONS"]`, and `allow_headers=["Content-Type", "Accept"]`.
- **Error sanitization:** `validation_exception_handler` returns field locations and messages without echoing raw `input` values; `unhandled_exception_handler` logs only `type(exc).__name__` and returns a generic HTTP 500 `ErrorResponse`.

## 5. Offline URL & XSS Safety
- **No outbound URL fetching:** `url_analysis.py` and `message_analysis.py` perform purely offline lexical/structural parsing using `urlsplit`, `idna`, and offline `tldextract` (`suffix_list_urls=()`). No HTTP clients or DNS lookups are invoked on user-submitted URLs.
- **Frontend rendering:** No `dangerouslySetInnerHTML` or `eval` usage in `frontend/src/`. Extracted URLs are displayed in defanged form (`hxxp://` / `hxxps://`).

## 6. Remaining Security Risks
- **Unauthenticated public endpoints:** As a stateless MVP without user accounts, API endpoints rely on CORS and upstream rate limiting; adding reverse-proxy rate limiting is recommended before public deployment.
- **Dependency updates:** `npm audit` and `pip-audit` were not run against external vulnerability databases in this offline sandbox; periodic dependency scanning in CI is recommended.
