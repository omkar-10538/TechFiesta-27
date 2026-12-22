---
milestone: v1.0 Hackathon MVP
version: 0.1.0
updated: 2026-12-18T14:46:18+05:30
---

# Roadmap

> **Current Phase:** 1 - Backend Foundation & Explainable AI Pipeline (Pending Approval)
> **Status:** awaiting_review

## Must-Haves (from SPEC & Research)

- [ ] Modular Python 3.14-compatible FastAPI backend with independent detection modules (Message, URL, QR/UPI, Phone, Investment)
- [ ] Evidence-grounded `google-genai` integration (`GEMINI_MODEL` configurable, defaulting to `gemini-3.8-flash`) with Pydantic JSON validation and deterministic fallback
- [ ] Offline-first lookalike URL engine (`tldextract` offline PSL, `idna`, `unicodedata`, `rapidfuzz`) + optional disabled-by-default Google Web Risk (URL-only)
- [ ] Hardened QR image decoder (`zxing-cpp` + `Pillow` primary, optional OpenCV fallback) + NPCI UPI URI/VPA analyzer without payment initiation
- [ ] Responsive React + Vite + TypeScript + Tailwind CSS UI with explainable risk cards, uncertainty framing, and India-first Victim Assistance Hub (`1930`, `cybercrime.gov.in`)
- [ ] Stateless zero-retention privacy, security & privacy tests, unit/integration tests, and end-to-end demonstration

---

## Phases

### Phase 1: Backend Foundation, Core Schemas & Explainable AI Pipeline
**Status:** ⬜ Not Started
**Objective:** Establish the Python 3.14-compatible FastAPI project skeleton, environment configuration, zero-PII logging hygiene, shared risk-scoring models, and the evidence-grounded Gemini + deterministic fallback explanation engine.
**Requirements:** REQ-01, REQ-02, REQ-03, NFR-01, NFR-02, NFR-04, NFR-05

**Deliverables:**
- `backend/` project structure, `requirements.txt` (core + `requirements-optional.txt`), `.env.example`, and `pydantic-settings` config (`GEMINI_API_KEY`, `GEMINI_MODEL=gemini-3.8-flash`, `ENABLE_WEB_RISK=false`).
- Core contracts & scoring specifications:
  - `Indicator` schema and indicator severity levels (`info`, `low`, `medium`, `high`, `critical`).
  - `0–100` heuristic risk scoring thresholds (`Low`, `Medium`, `High`, `Critical`) and **critical finding preservation rules** (deterministic evidence stored independently of Gemini; AI cannot override or downgrade deterministic findings).
  - Gemini Pydantic JSON response schema, backend `cited_indicator_ids` verification, deterministic fallback behavior, and normalized API error handling.
  - Backend/frontend REST integration contract principles (stateless request/response shapes, explicit consent flags, uncertainty & heuristic-score metadata).
- `GeminiExplainerService` using `google-genai` with Pydantic `response_schema`, timeout/retry bounds, server-side `cited_indicator_ids` verification, and automatic deterministic fallback.
- Redacting logger utility (masks phone numbers, UPI VPAs, and URLs; never logs raw user submissions).

**Acceptance Criteria:**
- [ ] `GET /api/v1/health` returns service status and active AI mode (`configured` vs `fallback`) without exposing secrets.
- [ ] Indicator schema, severity levels, `0–100` heuristic risk thresholds, critical finding preservation rules, Gemini response schema, API error handling, and backend/frontend contract principles are explicitly defined and tested.
- [ ] Model availability and `google-genai` structured output compatibility for `GEMINI_MODEL` (`gemini-3.8-flash`) are verified, with clean override via environment variable.
- [ ] Backend strips any hallucinated `cited_indicator_ids` not present in deterministic `Indicator[]` evidence and never allows Gemini to downgrade `Critical` deterministic rules.
- [ ] Unit tests verify fallback activation on missing key, `APIError(429)`, timeout, and invalid JSON/schema response.

---

### Phase 2: Message Scam, Layered URL Detection & Minimal E2E Message Demo
**Status:** ⬜ Not Started
**Objective:** Build and independently verify the top two priority detection modules—multilingual SMS/WhatsApp message analysis and offline-first layered URL scanning with consent-gated optional Web Risk—plus a minimal end-to-end message-analysis demonstration without expanding into full frontend development.
**Requirements:** REQ-04, REQ-05, REQ-06, CON-04, NFR-05

**Deliverables:**
- `message_analyzer`: supports English, Hindi (Devanagari), and Hinglish (Romanized Hindi-English) with language detection, mixed-language handling, confidence limitations for ambiguous/unsupported text, social-engineering lure rules (urgency, KYC/account suspension, fake refund/lottery, customer-care impersonation), embedded URL/phone extraction, and structured `Indicator[]` evidence.
- `url_analyzer`: `urllib.parse`, `idna` punycode decoding, `unicodedata` mixed-script/homoglyph detection, `tldextract(suffix_list_urls=())` offline PSL parsing, `rapidfuzz` Indian brand typosquatting, IP-literal / `@` userinfo / encoding obfuscation rules.
- Optional `WebRiskProvider` (`ENABLE_WEB_RISK=false` default): requires explicit user consent (`external_reputation_consent=true`), clearly discloses that the submitted URL (treating paths/query parameters as potentially sensitive) may be shared with Google, transmits URLs only (never messages/PII), and when unavailable continues local analysis while clearly indicating that external reputation checking could not be completed (never presenting an unchecked URL as verified safe).
- REST endpoints: `POST /api/v1/analyze/message` and `POST /api/v1/analyze/url`.
- **Minimal E2E Message Demo**: a minimal Vite/React probe or integration client wired strictly to `POST /api/v1/analyze/message` (deferring the full multi-channel polished UI to Phase 4) demonstrating submission, backend deterministic analysis, Gemini explanation, and deterministic fallback.

**Acceptance Criteria:**
- [ ] Message analyzer accurately detects English, Hindi (Devanagari), Hinglish (Romanized Hindi), and mixed-language scam samples, communicates confidence limitations for unsupported/ambiguous inputs, and keeps benign examples in every language at `Low` risk.
- [ ] URL analyzer catches punycode (`xn--`), Cyrillic/Latin homographs, misleading subdomains (`sbi.co.in.evil.xyz`), `@` userinfo, IP-literal URLs, and brand typosquatting offline.
- [ ] Web Risk integration requires explicit user consent, discloses clearly that the submitted URL may be shared with Google, makes **zero external requests** when disabled or when consent is absent/declined, keeps local URL analysis working independently, clearly reports when external reputation checking could not be completed (never presenting an unchecked URL as verified safe), and is covered by automated tests for all consent and failure states (`disabled`, `enabled+no_consent`, `enabled+declined`, `enabled+consented`, `enabled+unavailable`).
- [ ] Automated test confirms submitted URLs are never fetched/visited/DNS-resolved during analysis.
- [ ] Minimal E2E message-analysis demo successfully demonstrates message submission, backend analysis, Gemini explanation, and deterministic fallback.

---

### Phase 3: QR/UPI, Phone Number & Investment Claim Analyzers
**Status:** ⬜ Not Started
**Objective:** Deliver the remaining three modular detection engines—hardened QR image + UPI URI/VPA inspection, Indian phone number checks, and investment scam detection.
**Requirements:** REQ-07, REQ-08, REQ-09, NFR-03, NFR-05

**Deliverables:**
- `qr_upi_analyzer`: in-memory `BytesIO` upload handler with 5 MB cap (`413`), Pillow format allowlist (`PNG`/`JPEG`/`WEBP`, rejecting `SVG` `422`), `img.verify()` + `16 MP` decompression-bomb guard (`422`), `zxing-cpp` primary decoder + optional `cv2` fallback, and NPCI `upi://pay` / `upi://collect` / standalone VPA analyzer (required MVP scope; `upi://mandate` treated as optional and must not delay core functionality). Treats optional UPI fields (`sign`, `mc`, `tr`) as optional rather than mandatory/fraudulent when absent, distinguishes invalid structure, suspicious parameter combinations, unverified merchant claims, and unknown identities, and never labels an unfamiliar VPA fraudulent solely because it is unfamiliar.
- `phone_analyzer`: `phonenumbers` Indian (`IN`) format/type validation, suspicious pattern rules, and curated known-scam indicator dataset (strictly avoiding false labeling of unfamiliar numbers or prefixes).
- `investment_analyzer`: detects guaranteed/unrealistic returns, artificial urgency/FOMO, WhatsApp/Telegram "VIP tip" lures, and SEBI/regulator impersonation cues.
- REST endpoints: `POST /api/v1/analyze/qr-image`, `POST /api/v1/analyze/upi`, `POST /api/v1/analyze/phone`, and `POST /api/v1/analyze/investment`.

**Acceptance Criteria:**
- [ ] QR decoder extracts inert payloads from valid QR images via `zxing-cpp` + `Pillow` in memory without writing temporary files to disk or initiating payments.
- [ ] Upload security tests confirm oversized (>5 MB), decompression-bomb (>16 MP), corrupted, and `SVG` files are rejected cleanly with `413`/`422`.
- [ ] UPI analyzer flags `upi://pay` refund/cashback traps and suspicious parameter combinations, routes embedded `url` params to `url_analyzer` statically, does NOT treat absent optional fields (`sign`, `mc`, `tr`) as mandatory or automatic fraud indicators, distinguishes invalid structure, suspicious combinations, unverified merchant claims, and unknown identities, and never labels an unfamiliar VPA fraudulent solely because it is unfamiliar.
- [ ] Phone analyzer explicitly verifies that valid, unfamiliar Indian numbers are NOT labeled fraudulent solely due to unfamiliarity or prefix.
- [ ] Investment analyzer separates high-risk guaranteed-return scams from benign educational finance statements.

---

### Phase 4: Frontend Web Platform & India Victim Assistance Hub
**Status:** ⬜ Not Started
**Objective:** Build a polished, responsive React + Vite + TypeScript + Tailwind CSS interface for multi-channel scam checking, explainable risk reporting, and immediate India-first victim recovery guidance.
**Requirements:** REQ-10, REQ-11, NFR-01, NFR-04

**Deliverables:**
- `frontend/` React + Vite + TS + Tailwind app with clean navigation between **Scam Scanner** (tabs for Message, URL, QR / UPI, Phone Number, Investment Claim) and **Victim Assistance Hub**.
- **Explainable Risk Report UI**: Risk badge (`Low` / `Medium` / `High` / `Critical`), plain-language explanation, separated **Verified Detection Indicators** vs **AI Contextual Observations**, uncertainty & non-guarantee notice, explicit Web Risk status/disclosure (consent prompt when available, shared-URL notice when used, or clear notice when external checking was not performed/could not be completed without claiming the URL is verified safe), and safe non-executable display of URLs/UPI strings.
- **Victim Assistance Hub**: Emergency steps featuring helpline **`1930`**, official portal **`https://cybercrime.gov.in`**, immediate verified bank reporting instructions, interactive evidence preservation checklist (UTR/transaction IDs, screenshots, messages, sender IDs), and prominent disclaimer that ScamShield is an assistance tool, not an official fraud-reporting authority.
- Built-in safe sample payloads (e.g., "Try an example" chips for demoing scam vs safe inputs without typing from scratch).

**Acceptance Criteria:**
- [ ] All 5 scan channels submit to the FastAPI backend and render structured risk assessments, indicators, and recommendations cleanly on desktop and mobile viewports.
- [ ] No API keys or secrets exist in frontend source or built `dist/` bundle; no user scan history is persisted in `localStorage`/`IndexedDB`/backend DB.
- [ ] Victim Assistance Hub displays `1930`, `https://cybercrime.gov.in`, bank freeze guidance, evidence checklist, and the non-authority disclaimer clearly.
- [ ] Frontend unit/component tests pass via Vitest + React Testing Library.

---

### Phase 5: Security/Privacy Verification, E2E Testing & Hackathon Demo
**Status:** ⬜ Not Started
**Objective:** Validate end-to-end behavior across the integrated frontend and backend, run dedicated security and privacy regression checks, and prepare a reproducible hackathon demonstration package.
**Requirements:** REQ-12, NFR-01, NFR-02, NFR-03, NFR-04, NFR-05

**Deliverables:**
- Labelled synthetic/anonymised benchmark evaluation suite documenting the dataset, benign and suspicious sample distribution across all analyzers (messages, URLs, QR/UPI, phone numbers, investment claims), per-analyzer false-positive and false-negative measurements, and known limitations (without inventing arbitrary accuracy targets or using real victim information).
- Regression tests for hallucinated Gemini evidence IDs (verifying server-side stripping and preservation of deterministic findings) and deterministic fallback behavior.
- Automated security & privacy test suite covering malformed/oversized/SVG QR images, safe URL parsing (zero auto-fetching, Web Risk consent boundaries, and failure status reporting), sensitive-data log redaction, zero DB/scan-history persistence, and frontend bundle secret scanning.
- End-to-end integration tests & scripted/interactive demo walkthrough covering realistic Indian scam scenarios (fake KYC SMS in English/Hinglish, punycode lookalike bank URL, UPI refund QR code, fake customer-care number, guaranteed-return crypto pitch) and benign controls.
- Final `README.md` with Windows 11 + Python 3.14 setup instructions, env var documentation (`GEMINI_MODEL`, `ENABLE_WEB_RISK`), benchmark summary/limitations, architecture diagram, and privacy/disclaimer summary.

**Acceptance Criteria:**
- [ ] Benchmark evaluation documents the labelled synthetic/anonymised dataset, benign vs suspicious sample distribution, per-analyzer false-positive and false-negative measurements, and known limitations (no fabricated accuracy targets).
- [ ] All test suites enforce meaningful assertions with no silently ignored test failures; any skipped test (such as live external API checks without credentials) has documented justification.
- [ ] Regression and security/privacy test suites verify hallucinated Gemini indicator IDs, deterministic fallback, malformed QR images, safe URL parsing/consent/failure handling, and sensitive-data log masking.
- [ ] Frontend `vitest` suite and production `npm run build` succeed cleanly with zero TypeScript or bundler errors.
- [ ] Live integrated FastAPI + Vite demonstration executes end-to-end across all 5 channels + Victim Assistance Hub in both Gemini-enabled and deterministic fallback modes.

---

## Progress Summary

| Phase | Status | Requirements | Complete |
|-------|--------|--------------|----------|
| 1. Backend Foundation & AI Pipeline | ⬜ | REQ-01, REQ-02, REQ-03 | — |
| 2. Message, URL & Minimal Demo | ⬜ | REQ-04, REQ-05, REQ-06 | — |
| 3. QR/UPI, Phone & Investment | ⬜ | REQ-07, REQ-08, REQ-09 | — |
| 4. Frontend & Victim Assistance Hub | ⬜ | REQ-10, REQ-11 | — |
| 5. Security, E2E & Demo | ⬜ | REQ-12, NFR-01..05 | — |

---

*Last updated: 2026-12-18*
