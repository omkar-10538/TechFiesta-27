---
phase: 0
researched_at: 2026-12-18
discovery_level: 3
---

# ScamShield — Pre-Roadmap Technical Research

## Objective
Evaluate and lock in Windows 11 + Python 3.14-compatible libraries, SDKs, failure-handling patterns, and security boundaries for **ScamShield** before finalizing `.gsd/REQUIREMENTS.md` and `.gsd/ROADMAP.md`.

### Verified Local Target Environment
Checked on workspace host (`2026-12-18`):
- **OS**: Microsoft Windows 11 (`Microsoft Windows NT 10.0.26200.0`, x64)
- **Python**: `Python 3.14.7` (`C:\Python314\python.exe`)
- **Node.js / npm**: `v24.20.0` / `npm 11.19.0`

Because Python 3.14 is a recent release, native C/C++ extensions must either provide `cp314-win_amd64` or `abi3` wheels on PyPI, or have pure-Python packaging, to avoid broken source builds on Windows 11.

---

## Discovery Level
**Level 3** — Deep-dive architecture, Windows 11 / Python 3.14 compatibility verification, security threat modeling, and external API policy review across all 5 requested technical domains.

---

## Key Decisions

### Decision 1: Gemini API SDK & Grounded Structured Output
**Question:** Which Python SDK should power Gemini analysis, and how do we guarantee schema validity, bounded latency, grounded explanations, and seamless fallback?

**Options Considered:**
1. **`google-genai` (Official Unified SDK)**: Current active SDK (`googleapis/python-genai`), natively supports Python 3.14, async `.aio` client, `HttpOptions(timeout=..., retry_options=HttpRetryOptions(...))`, and direct Pydantic v2 `response_schema` parsing via `response.parsed`. Uses `GEMINI_API_KEY` from environment variables.
2. **`google-generativeai` (Legacy SDK)**: Deprecated — reached permanent end-of-life on **November 30, 2025**. Should not be used.
3. **Raw `httpx` REST calls**: Unnecessary boilerplate for schema serialization, error normalization, and retries.

**Decision:** Use **`google-genai`** with **`gemini-3.8-flash`** (proposed default, configurable via `GEMINI_MODEL` in backend env; verify model availability & API compatibility during implementation). Never use `google-generativeai`.
**Confidence:** High

### Decision 2: Windows 11 + Python 3.14 QR Decoding
**Question:** Which QR decoding library works reliably on Windows 11 x64 + Python 3.14 with minimal installation friction and strong accuracy on dense UPI QRs?

**Options Considered:**
1. **`zxing-cpp` (`>=3.1.1`) + `Pillow`**: Modern C++20 core with official `cp314-win_amd64` PyPI wheels (`3.1.x` / `3.2.x`), accepts `PIL.Image` objects directly without needing OpenCV or NumPy, and outperforms OpenCV and ZBar on rotated, perspective-skewed, and high-density/high-version QR codes (common in dynamic merchant UPI QRs).
2. **`opencv-python-headless` (`QRCodeDetector`)**: Provides `cp37-abi3` wheels compatible with Python 3.14 without GUI dependencies (`cv2` headless), and supports `decodeCurved()`. However, pulls in OpenCV + NumPy (~70–90 MB) and loses grid integrity on dense/small-module QR codes.
3. **`pyzbar` (`0.1.9`)**: Unmaintained (`0.1.9`), depends on bundled `libzbar-64.dll` / `libiconv.dll` + Windows Visual C++ Redistributable (`FileNotFoundError` failure mode on Windows if runtime DLLs are missing), requires OS-level `libzbar0` outside Windows, and performs poorly on dense or skewed QR codes.

**Decision:** Use **`zxing-cpp` + `Pillow`** as the **primary QR decoder** (zero NumPy/OpenCV requirement, zero temp-file disk writes via `io.BytesIO`, native `cp314` Windows wheel). Optionally support **`opencv-python-headless`** as a **graceful secondary fallback** (activated only if installed and `zxing-cpp` returns 0 codes on noisy/warped images). Reject `pyzbar`.
**Confidence:** High

### Decision 3: UPI URI Parsing & Safety Policy
**Question:** How should ScamShield parse and evaluate `upi://pay`, `upi://collect`, and standalone VPAs safely?

**Decision:** Implement a pure-Python deterministic parser (`urllib.parse.urlparse` + `parse_qs`) modeled on the **NPCI UPI Linking & Deep-Linking Specification** (`pa`, `pn`, `am`, `mam`, `cu`, `tn`, `tr`, `tid`, `mc`, `mode`, `orgid`, `sign`, `url`). Never initiate payments, never render clickable `upi://` intent links, never fetch callback `url`s, and never equate syntactically valid VPAs or `pn` display names with verified identities.
**Confidence:** High

### Decision 4: Lookalike URL & Domain Detection
**Question:** How do we detect IDN homographs, punycode, misleading subdomains, encoding tricks, and typosquatting without touching suspicious URLs over the network?

**Decision:** Build an **offline-first layered URL analyzer** using Python stdlib (`urllib.parse`, `unicodedata`, `ipaddress`) + **`idna`** (punycode decode) + **`tldextract`** (`suffix_list_urls=()` to force bundled PSL snapshot with zero network calls) + **`rapidfuzz`** (`cp314-win_amd64` wheel for fast brand typosquatting similarity). Never automatically visit, fetch, or DNS-resolve submitted URLs.
**Confidence:** High

### Decision 5: External Threat Intel (Safe Browsing vs. Web Risk)
**Question:** Should ScamShield integrate Google Safe Browsing or Google Cloud Web Risk, and under what licensing/failure rules?

**Decision:** Keep external URL reputation **strictly optional** using **Google Cloud Web Risk API** and **disabled by default** (`ENABLE_WEB_RISK=false`) unless credentials are explicitly configured. Never transmit submitted messages, personal information, or other scan content to external reputation providers; clearly disclose in API/UI when a submitted URL is shared with an external provider; and ensure local URL analysis always continues when external services are unavailable.
**Confidence:** High

---

## Detailed Technical Findings

### 1. Gemini API (`google-genai`)

#### SDK Comparison
| Aspect | `google-genai` (Recommended) | `google-generativeai` (Rejected) |
|--------|------------------------------|----------------------------------|
| Lifecycle Status | Active, official unified SDK (1.x -> 3.x) | Deprecated; End-of-Life Nov 30, 2025 |
| Python 3.14 Support | Yes | Unmaintained |
| Structured Output | Native `response_schema=PydanticModel` -> `response.parsed` | Legacy schema handling |
| Async Support | Native `client.aio` async context manager | Limited |
| Timeout & Retries | Built-in `types.HttpOptions(timeout=..., retry_options=types.HttpRetryOptions(...))` | Manual wrappers |

#### Structured JSON Output with Pydantic
- Pass a Pydantic v2 `BaseModel` directly to `config={"response_mime_type": "application/json", "response_schema": GeminiAnalysisOutput}` using `Field(description=...)` on every field to guide classification accuracy.
- Use `response.parsed` and re-validate defensively with `GeminiAnalysisOutput.model_validate(...)` (handling cases where `response.parsed` is `None` or raw JSON needs parsing).

#### Timeout, Retry, Rate-Limit, and Failure Handling
- **Timeouts**: `types.HttpOptions(timeout=15_000)` (15s in milliseconds) plus an outer `asyncio.wait_for(..., timeout=18.0)` guard in the FastAPI service so user requests never hang.
- **Retries**: `types.HttpRetryOptions(attempts=2, initial_delay=0.5, max_delay=2.0, exp_base=2.0, jitter=0.3, http_status_codes=[408, 429, 500, 502, 503, 504])`. Keeping attempts small (`2`) avoids compounding tail latency on 429 rate limits (Gemini Free Tier has low RPM/RPD caps per project).
- **Exceptions**: Catch `google.genai.errors.APIError` (inspect `e.code`: `401`/`403` invalid key, `429` quota/rate limit, `5xx` upstream outage), `TimeoutError` / `asyncio.TimeoutError`, and `pydantic.ValidationError`. Never return raw stack traces or API key details to the client.
- **Environment Hygiene**: Read `GEMINI_API_KEY` and `GEMINI_MODEL` (proposed default `gemini-3.8-flash`) exclusively on the FastAPI backend via `pydantic-settings` / `os.getenv`. Never expose them to Vite (`VITE_*` env vars). Verify exact `gemini-3.8-flash` model availability and API compatibility during Phase 1 implementation.

#### Deterministic Fallback & Evidence Grounding Architecture
1. **Stage 1 — Deterministic Detection Engine (Always Runs First):**
   Each analyzer (`message`, `url`, `qr_upi`, `phone`, `investment`) produces a typed `DetectionResult` containing:
   - `indicators`: list of structured `Indicator(id, category, severity, title, evidence_snippet, rule_explanation)`
   - `base_score` (0–100) and `deterministic_risk_level` (`Low`, `Medium`, `High`, `Critical`)
   - `extracted_artifacts` (sanitized/masked identifiers, parsed UPI fields, domain breakdown)
2. **Stage 2 — Evidence-Grounded Gemini Synthesis (Optional / When Configured):**
   - Gemini receives the **masked/sanitized user input** (phone numbers/accounts partially masked where appropriate before prompt construction) **plus** the exact list of Stage 1 `indicators` and their IDs.
   - Gemini's Pydantic schema requires:
     - `summary_plain_language`: simple explanation for non-technical users
     - `cited_indicator_ids: list[str]`: MUST reference IDs from Stage 1 indicators
     - `additional_contextual_cues: list[str]`: linguistic/social-engineering observations explicitly labeled as *AI contextual observations (unverified)*
     - `confidence_note`: explicit uncertainty statement
     - `recommended_actions`: prioritized safety/victim steps
   - **Grounding Guardrail (Post-Validation)**: Backend filters `cited_indicator_ids` to only IDs actually produced by Stage 1 (discarding any hallucinated IDs). Gemini may refine nuance/explanation and add bounded contextual adjustment, but **cannot downgrade Critical deterministic indicators** (e.g., `upi://pay` disguised as refund, Safe Browsing hit, known homograph attack) and **cannot state definitive/guaranteed fraud**.
3. **Stage 3 — Deterministic Fallback:**
   - Triggered whenever `GEMINI_API_KEY` is unset, Gemini times out, hits `429`/5xx, or returns invalid schema.
   - Synthesizes a clean plain-language summary directly from the Stage 1 `indicators`, sets `analysis_mode = "deterministic_fallback"`, and returns a complete, helpful response with zero degradation to core checks.

---

### 2. Windows-Compatible QR Decoding

#### Library Comparison
| Library | Windows 11 + Python 3.14 Status | Dense / Skewed QR Accuracy | Dependencies & Footprint | Verdict |
|---------|----------------------------------|----------------------------|--------------------------|---------|
| **`zxing-cpp`** (`>=3.1.1`) | Official `cp314-win_amd64` wheel on PyPI | **Excellent** (handles rotation, perspective skew, high-version dense QRs) | Lightweight C++ extension; works directly with `Pillow` `Image` | **Primary** |
| **`opencv-python-headless`** (`>=4.12` / `5.x`) | `cp37-abi3` `win_amd64` wheel works on 3.14 | **Moderate** (good for `decodeCurved()`, weaker on dense matrices) | Heavy (~70–90 MB with `numpy`) | **Optional Fallback** |
| **`pyzbar`** (`0.1.9`) | `win_amd64` wheel bundles DLLs, but fragile (`FileNotFoundError` if VC++ runtime missing) | **Poor** on skewed/dense codes | Unmaintained (`0.1.9`), external `libzbar0` needed on Linux/macOS | **Reject** |

#### Windows 11 Installation Notes
- `zxing-cpp` + `Pillow` install cleanly with `pip install zxing-cpp pillow` using pre-built `win_amd64` wheels (no MSVC build tools needed for standard Python 3.14 x64).
- If `opencv-python-headless` is included as an optional fallback (`requirements-optional.txt` or `try: import cv2`), ensure `pip>=24` so `abi3` wheels resolve cleanly without triggering source compilation.

#### Safe Extraction & Malformed / Oversized Image Defenses
- **Zero Disk Persistence**: Read `UploadFile` into bounded memory (`io.BytesIO`), never saving user QR images to disk (and if any temp file were ever created, enforce `try/finally` unlink).
- **Hard Upload Size Limit**: Enforce `MAX_UPLOAD_BYTES = 5 * 1024 * 1024` (5 MB) while streaming/reading chunks; return `HTTP 413` if exceeded.
- **Strict Format Allowlist**: Allow only `PNG`, `JPEG`, and `WEBP` (verified via Pillow `img.format`, not just filename/MIME header). Explicitly reject `SVG` (XSS/XXE risk), `GIF`, `TIFF`, and non-images (`UnidentifiedImageError` -> `HTTP 422`).
- **Decompression Bomb Protection**:
  - Configure `warnings.simplefilter("error", Image.DecompressionBombWarning)` and check `width * height <= 16_777_216` (max 4096×4096 pixels) before `.load()`.
  - Call `img.verify()` on the `BytesIO` stream, then `seek(0)` and re-open before decoding pixel data.
  - Run CPU-bound decoding inside `starlette.concurrency.run_in_threadpool` so the FastAPI event loop stays non-blocking.
- **Inert Payload Handling**: Extract `barcode.text` strictly as a plain UTF-8 string. Never open URLs, execute intents, or render raw clickable `upi://` links. If multiple QR codes exist in one image, inspect all and flag multi-QR ambiguity.

---

### 3. UPI URI Analysis

#### NPCI Specification Breakdown
| Parameter | Meaning | Requirement | Fraud / Spoofing Risk |
|-----------|---------|-------------|------------------------|
| `pa` | Payee VPA (`name@psp`) | **Mandatory** | Lookalike handles (`support@ybl` impersonating bank), personal handle for claimed merchant |
| `pn` | Payee Display Name | **Mandatory** | **Unverified free text** — attacker can set `pn=SBI Customer Care` or `Refund Claim` |
| `am` | Transaction Amount | Optional (static QR) / Mandatory (dynamic) | Pre-filled unexpected debit amount; user thinks they are "receiving" money |
| `cu` | Currency (`INR` only) | Optional (defaults `INR`) | Non-INR or malformed currency |
| `tn` | Transaction Note | Optional | Social engineering text ("Refund approved", "Cashback prize", "KYC fee") |
| `tr` | Transaction Ref ID | Conditional (mandatory for dynamic merchant) | Missing on claimed official merchant/bill request |
| `mc` | 4-digit Merchant Category Code | Optional (P2P) / Conditional (merchant) | Absent or `0000` when claiming verified merchant/bank |
| `tid` | Terminal ID | Optional/Conditional | Useful structural signal for legitimate POS vs ad-hoc P2P |
| `mode` | 2-digit Initiation Mode | Conditional/Optional | Unusual/forced intent modes |
| `orgid` | Originating PSP/Org ID | Conditional/Optional | Should align with signed merchant flows |
| `sign` | Digital Signature | Conditional | Unsigned QR claiming verified corporate/merchant status |
| `mam` | Minimum/Mandate Amount | Conditional (Mandates) | Mandate ceiling abuse / recurring debit confusion |
| `url` | Callback/Fallback URL | Optional | Embedded phishing URL inside UPI payload |

#### Suspicious Patterns & Safety Rules
- **Scheme Detection**: Distinguish `upi://pay` (always a **debit** when user enters PIN) vs `upi://collect` (pull request) vs `upi://mandate` (recurring debit authorization).
- **Refund / Receive-Money Trap**: Any `upi://pay` or `upi://collect` paired with `tn`/`pn`/user-context keywords like `refund`, `cashback`, `prize`, `receive`, `kyc`, `verify` is flagged **High/Critical** with clear explanation: *Entering a UPI PIN only sends money out—never receives money.*
- **Parameter Pollution & Validation**: Detect duplicate query keys (`parse_qs` len > 1), malformed VPA syntax, negative/zero/excessive `am` or `mam` anomalies, and route any `url` parameter through the static URL analyzer.
- **No False Authority**: Syntactically valid `pa` (`^[a-zA-Z0-9._-]{2,256}@[a-zA-Z0-9.-]{2,64}$`) and official-sounding `pn` NEVER mean verified identity.

---

### 4. Lookalike URL Detection

#### Attack Vectors Covered
1. **IDN Homographs & Punycode**: Domains starting with `xn--` or containing non-ASCII characters (e.g., Cyrillic `а`/`о`/`с`/`е` mixed with Latin `a`/`o`/`c`/`e`).
2. **Misleading Subdomains**: Placing a trusted brand in the subdomain while the registered domain is attacker-controlled (e.g., `sbi.co.in.kyc-update.xyz` -> registered domain is `kyc-update.xyz`).
3. **URL Encoding & Userinfo Tricks**: Percent-encoded host/path obfuscation, `@` userinfo spoofing (`https://hdfcbank.com@evil.site`), raw IPv4/IPv6/hex-IP URLs, unusual ports (`:8443`).
4. **Typosquatting & Combosquatting**: Character substitution (`0/o`, `1/l/i`), omissions, transpositions, or hyphenated lures (`paytm-kyc-help.in`, `npci-verify.online`).

#### Python Library Pipeline (100% Offline & Safe)
- **`urllib.parse`**: Structural parsing without network I/O.
- **`idna`**: Decode `xn--` labels to Unicode for script and confusable inspection.
- **`unicodedata` (stdlib) + curated confusable map**: Detect mixed scripts within a domain label and normalize homoglyphs + leetspeak into a comparison skeleton.
- **`tldextract` (`5.4.0`)**: MUST be initialized with `TLDExtract(suffix_list_urls=())` so it uses its **bundled Public Suffix List snapshot** and **never initiates outbound HTTP calls** to fetch PSL updates.
- **`rapidfuzz` (`3.14.7`)**: Fast C++ similarity scoring (`fuzz.ratio` / `DamerauLevenshtein`) against a curated list of protected Indian banking, UPI/PSP, telecom, and government domains (e.g., `sbi.co.in`, `onlinesbi.sbi`, `hdfcbank.com`, `icicibank.com`, `axisbank.com`, `npci.org.in`, `rbi.org.in`, `cybercrime.gov.in`, `paytm.com`, `phonepe.com`, `gpay` / `google.com`).

#### Safety Rule
- **Zero Auto-Fetching**: Never send `GET`, `HEAD`, browser renderers, or DNS lookups to submitted URLs.

---

### 5. External API Considerations (Safe Browsing vs. Web Risk)

| Criterion | Google Safe Browsing API (v5 / v4 legacy) | Google Cloud Web Risk API |
|-----------|-------------------------------------------|---------------------------|
| **Commercial Use** | **Prohibited** (strictly non-commercial) | **Permitted** (commercial & enterprise) |
| **Pricing** | Free (quota-limited via Developers Console) | Free up to 100k Lookup (`uris.search`) calls/mo; ~$0.50/1k after |
| **API Lifecycle** | v4 deprecated; v5 current | Current GCP REST/gRPC API |
| **Privacy Impact** | Sends URL/hash prefix to Google | Sends URL/hash prefix to Google Cloud |

**Integration Policy:**
- External URL reputation checks use **Google Cloud Web Risk** as an **optional** integration (**disabled by default**, `ENABLE_WEB_RISK=false`) behind a clean `ReputationProvider` interface.
- **Strict Scope of External Sharing**: Only the submitted URL (never messages, phone numbers, UPI/QR payloads, or PII) may be sent to Web Risk when explicitly enabled, and the API/UI must clearly disclose when a submitted URL is shared with an external provider.
- Enforces strict timeout (3s), catches all HTTP/auth errors, and falls back seamlessly to local layered heuristics so URL scanning always works offline and never fails on missing/expired keys.

---

## Proposed Integration Architecture (Stateless & Modular)

```text
React + Vite + TS + Tailwind (Frontend)
  │  POST /api/v1/analyze/{channel}  (or unified /api/v1/analyze)
  ▼
FastAPI REST API (Backend — Stateless, Zero DB, No PII Logging)
  ├─ Input Validation & Sanitization (Pydantic v2 + BytesIO image guard)
  ├─ Channel Analyzers (Independent, Unit-Testable Modules)
  │    ├─ message_analyzer   (SMS/WhatsApp social engineering + embedded URL/phone extraction)
  │    ├─ url_analyzer       (urllib + idna + tldextract[offline] + rapidfuzz + optional Web Risk)
  │    ├─ qr_upi_analyzer    (Pillow guard + zxing-cpp -> upi_parser + UPI fraud rules)
  │    ├─ phone_analyzer     (phonenumbers IN validation + pattern/curated DB; no unfamiliarity bias)
  │    └─ investment_analyzer(return-guarantee, urgency, unregulated/SEBI-impersonation signals)
  ├─ Deterministic Risk Scorer & Evidence Aggregator
  │    └─ Produces Indicator[] + base score + Low/Medium/High/Critical + safety boundaries
  └─ AI Explanation Synthesizer (`google-genai` / `GEMINI_MODEL`, default `gemini-3.8-flash`)
       ├─ Grounded strictly in Indicator[] IDs + masked input
       └─ Automatic Deterministic Fallback on missing key / timeout / 429 / validation error
```

---

## Recommended Dependencies (Windows 11 + Python 3.14 Verified)

### Backend (`backend/requirements.txt`)
| Package | Target Constraint | Purpose | Python 3.14 / Win11 Notes |
|---------|-------------------|---------|---------------------------|
| `fastapi` | `>=0.115,<1.0` | REST API framework | Pure Python + Starlette |
| `uvicorn[standard]` | `>=0.32` | ASGI server | Windows compatible |
| `pydantic` | `>=2.10,<3.0` | Request/response & Gemini schemas | Avoid Pydantic v1 (deprecated on 3.14) |
| `pydantic-settings` | `>=2.6` | Env var config (`GEMINI_API_KEY`, etc.) | Pure Python |
| `python-multipart` | `>=0.0.18` | QR image `UploadFile` parsing | Pure Python |
| `google-genai` | `>=1.0` | Official Gemini SDK (replaces deprecated `google-generativeai`) | Python 3.14 supported |
| `zxing-cpp` | `>=3.1.1` | Primary QR decoder (PIL Image input) | Pre-built `cp314-win_amd64` wheel |
| `pillow` | `>=11.0` | Image validation, decompression-bomb guard | `cp314-win_amd64` wheel |
| `tldextract` | `>=5.1` | Offline PSL domain extraction (`suffix_list_urls=()`) | Pure Python |
| `idna` | `>=3.10` | Punycode / IDN decoding | Pure Python |
| `rapidfuzz` | `>=3.10` | Fast typosquatting string similarity | Pre-built `cp314-win_amd64` wheel |
| `phonenumbers` | `>=8.13` | Indian (`IN`) phone parsing & validation | Pure Python |
| `httpx` | `>=0.28` | Optional Web Risk client & FastAPI `TestClient` | Pure Python |
| `pytest` / `pytest-asyncio` | `>=8.3` / `>=0.24` | Unit & integration tests | Dev/test dependency |

*Optional (`backend/requirements-optional.txt`):* `opencv-python-headless>=4.12` (secondary QR fallback only if needed; omitted from core to keep install lean).

### Frontend (`frontend/package.json`)
- `react`, `react-dom`, `vite`, `typescript`, `tailwindcss` (v4 or v3 with PostCSS), `lucide-react` (icons), `vitest` + `@testing-library/react` (frontend unit tests).

---

## Security & Failure-Handling Summary
1. **Zero-Retention Privacy**: No database, no scan history, no uploaded file persistence (`BytesIO` only), no logging of raw submitted messages/URLs/numbers/QR payloads; custom logging filter masks phone/UPI/URL identifiers if operational errors are logged.
2. **Credential Isolation**: `GEMINI_API_KEY` and optional `WEB_RISK_API_KEY` live strictly in backend `.env` (gitignored); frontend communicates only with FastAPI endpoints.
3. **Upload & SSRF Hardening**: Strict 5 MB limit, 16 MP pixel cap, `PNG/JPEG/WEBP` allowlist, zero URL auto-fetching, zero `upi://` intent triggering.
4. **Epistemic Honesty**: UI and API responses always surface uncertainty, cite specific indicators, separate deterministic evidence from AI contextual cues, never claim guaranteed fraud detection, and prominently display the non-authority disclaimer + India victim assistance (`1930`, `https://cybercrime.gov.in`, verified bank channels, evidence preservation).

---

## Testing Requirements
1. **Unit Tests (Per Module)**:
   - `test_message_analyzer`: UPI refund lures, fake KYC SMS, WhatsApp impersonation, benign banking alerts (false-positive check).
   - `test_url_analyzer`: `xn--` punycode/Cyrillic homograph, misleading subdomains, `@` userinfo, IP host, typosquatting (`rapidfuzz`), offline `tldextract` verification (assert zero outbound HTTP calls).
   - `test_qr_upi_analyzer`: valid static QR decode, `upi://pay` refund trap, parameter pollution, malformed/corrupted file (422), oversized/decompression bomb image (413/422), SVG/non-image rejection (422), non-QR image handling.
   - `test_phone_analyzer`: valid `+91`/10-digit Indian numbers, suspicious patterns, curated known indicators, and **explicit assertion that unfamiliar valid numbers are NOT labeled fraudulent**.
   - `test_investment_analyzer`: guaranteed high-return crypto/stock claims, urgency/Telegram group lures vs benign educational financial text.
2. **AI & Fallback Tests (Mocked `google-genai`)**:
   - Valid Pydantic structured output + grounding filter stripping hallucinated indicator IDs.
   - Fallback activation on: missing `GEMINI_API_KEY`, `APIError(429)`, `TimeoutError`, and malformed/invalid schema output.
3. **Integration Tests (FastAPI `TestClient`)**:
   - End-to-end API contract tests for all endpoints, CORS/validation errors, and zero-PII log verification.

---

*Last updated: 2026-12-18*
