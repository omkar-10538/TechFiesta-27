---
milestone: v1.0 Hackathon MVP
updated: 2026-12-18T14:40:47+05:30
---

# Requirements

## Overview

Requirements derived from [SPEC.md](file:///C:/Users/Gayatri_Patil/OneDrive/Desktop/Techfiesta_2027/.gsd/SPEC.md) and approved [RESEARCH.md](file:///C:/Users/Gayatri_Patil/OneDrive/Desktop/Techfiesta_2027/.gsd/RESEARCH.md) decisions for **ScamShield** (v1.0 MVP).

---

## Functional Requirements

| ID | Requirement | Source | Phase | Status |
|----|-------------|--------|-------|--------|
| REQ-01 | Unified stateless FastAPI backend with versioned REST endpoints, Pydantic v2 validation, and health/config status reporting | SPEC Goal 1, 4 | 1 | Pending |
| REQ-02 | Deterministic risk scoring engine producing structured `Indicator[]` evidence, a `0–100` **heuristic risk score** (explicitly not a probability of fraud), and `Low` / `Medium` / `High` / `Critical` levels using thresholds and indicator severities defined during Phase 1 planning; deterministic evidence is preserved independently of Gemini and AI explanations can never override deterministic security findings | SPEC Goal 2 | 1 | Pending |
| REQ-03 | Evidence-grounded Gemini explanation service (`google-genai`, configurable `GEMINI_MODEL` defaulting to `gemini-3.8-flash`) with Pydantic JSON validation, backend `cited_indicator_ids` verification, high-confidence finding preservation, and automatic deterministic fallback | SPEC Goal 2 | 1 | Pending |
| REQ-04 | Message scam detection module for SMS & WhatsApp text supporting **English, Hindi (Devanagari), and Hinglish (Romanized Hindi-English)** wherever feasible, including language detection, mixed-language input handling, explicit confidence limitations on mixed/ambiguous text, social-engineering/KYC/bank/refund lure detection, and embedded URL/phone extraction | SPEC Goal 1 (P1) | 2 | Pending |
| REQ-05 | Layered offline-first URL detection module (`urllib.parse`, `idna` punycode, `unicodedata` homographs, `tldextract` with `suffix_list_urls=()`, `rapidfuzz` typosquatting, `@` userinfo / IP-literal checks) without auto-visiting URLs | SPEC Goal 1 (P2) | 2 | Pending |
| REQ-06 | Optional Google Web Risk URL reputation integration: **disabled by default**, requires **explicit user consent** before sharing any submitted URL externally, clearly discloses exact URL data transmitted (treating paths and query parameters as potentially sensitive), never transmits messages/phone numbers/unrelated PII, and allows local URL analysis to run independently when external services are disabled or unavailable | SPEC Goal 1, 4 | 2 | Pending |
| REQ-07 | QR payment decoding & UPI analysis (`zxing-cpp` + `Pillow` primary, optional OpenCV fallback, `BytesIO` zero-disk processing, NPCI `upi://pay` / `upi://collect` / VPA inspection without initiating payments) | SPEC Goal 1 (P5) | 3 | Pending |
| REQ-08 | Phone number check module (`phonenumbers` Indian validation, suspicious pattern rules, curated known-scam indicators; never flagging numbers solely for unfamiliarity or prefix) | SPEC Goal 1 (P6) | 3 | Pending |
| REQ-09 | Investment scam detection module (guaranteed/unrealistic return claims, urgency/FOMO, unregulated/SEBI-impersonation red flags) | SPEC Goal 1 (P7) | 3 | Pending |
| REQ-10 | Responsive React + Vite + TypeScript + Tailwind CSS web UI for multi-channel scam submission and explainable risk visualization (with explicit uncertainty framing) | SPEC Goal 1, 2 | 4 | Pending |
| REQ-11 | India-first Victim Assistance Hub directing users to helpline **`1930`** and **`https://cybercrime.gov.in`**, recommending bank contact strictly through **verified official channels only** (official bank app, official website, or number printed on the card/passbook—never inventing or guessing bank contact numbers), with immediate response steps, evidence preservation guidance (transaction/UTR IDs, screenshots, messages, sender IDs), and a clear non-authority disclaimer | SPEC Goal 3 (P4) | 4 | Pending |
| REQ-12 | End-to-end verification, security/privacy test suite, labelled **synthetic/anonymised** benchmark evaluation (covering suspicious + benign bank notifications, payment requests, investment claims, and customer-care numbers across channels to measure false positives & false negatives), and live demonstration scenarios (scam + benign + fallback flows) | SPEC Success Criteria | 5 | Pending |

---

## Non-Functional Requirements

| ID | Requirement | Category | Phase | Status |
|----|-------------|----------|-------|--------|
| NFR-01 | Stateless zero-retention processing: no database, no persistent scan history, no auth, and immediate in-memory discard of submitted content & QR images | Privacy | All | Pending |
| NFR-02 | Log hygiene & credential isolation: never log raw submitted content/PII, mask sensitive identifiers in error logs, and keep `GEMINI_API_KEY` / Web Risk keys strictly server-side | Security | 1, 5 | Pending |
| NFR-03 | QR upload DoS & XSS defense: 5 MB upload cap (`413`), strict `PNG`/`JPEG`/`WEBP` allowlist (reject `SVG`), 16 MP (`4096×4096`) decompression-bomb pixel cap (`422`) | Security | 3, 5 | Pending |
| NFR-04 | Epistemic safety & scoring integrity: label the `0–100` output clearly as a heuristic risk score (not fraud probability), communicate uncertainty and multilingual/input limitations, separate deterministic evidence from AI contextual cues, never allow AI to override deterministic findings, and never present predictions as definitive/guaranteed fraud proof | Safety / UX | 1, 4 | Pending |
| NFR-05 | Modularity, accuracy & false-positive testing: each channel detector is independently unit-tested against **both suspicious and benign synthetic/anonymised samples** (legitimate bank notifications, payment requests, investment claims, customer-care numbers), measuring false positives and false negatives, with all backend + frontend test suites passing on Windows 11 x64 / Python 3.14.7 | Quality | All | Pending |

---

## Constraints

| ID | Constraint | Source | Impact |
|----|------------|--------|--------|
| CON-01 | Verified host environment: Windows 11 x64 + Python 3.14.7 + Node v24.20.0 | Research | All Python packages must support Python 3.14 / `win_amd64` wheels |
| CON-02 | Frontend: React + Vite + TypeScript + Tailwind CSS; Backend: Python + FastAPI | SPEC / Clarifications | Clean REST contract, CORS config, separated `frontend/` and `backend/` |
| CON-03 | Out of scope in v1: DB, auth/login, scan history, bots, browser extensions, SMS/call interception, voice processing, screenshot OCR, payment initiation | SPEC / Clarifications | Keep scope focused on core 5 analyzers + Victim Assistance |
| CON-04 | Never visit/fetch/DNS-resolve submitted URLs; Web Risk is disabled by default, requires explicit user consent + clear transmission disclosure (treating URL paths/query parameters as potentially sensitive), and must never transmit messages, phone numbers, or unrelated PII; local analysis always works independently | Security / Privacy | Offline-first URL engine + explicit consent & URL-only boundary on optional Web Risk |

---

## Traceability Matrix

| Requirement | Phase | Verification Target | Status |
|-------------|-------|---------------------|--------|
| REQ-01 | 1 | FastAPI health/config endpoint, Pydantic v2 validation, zero-retention stateless API contract tests | Pending |
| REQ-02 | 1 | Heuristic `0–100` scoring & Phase 1 threshold/severity tests; asserts deterministic evidence preserved & never overridden by AI | Pending |
| REQ-03 | 1 | Mocked `google-genai` (`gemini-3.8-flash` / `GEMINI_MODEL`) tests: structured JSON validation, `cited_indicator_ids` verification, fallback on key/429/timeout/schema failure | Pending |
| REQ-04 | 2 | Message analyzer unit/integration tests covering English, Hindi, Hinglish, mixed-language detection, confidence limitations, and benign bank SMS false-positive controls | Pending |
| REQ-05 | 2 | Offline URL analyzer tests (punycode, homograph, subdomain, `@`/IP, typosquatting) + assertion of zero outbound HTTP calls | Pending |
| REQ-06, CON-04 | 2, 4 | Web Risk disabled-by-default check, explicit user-consent gate & URL path/query sensitivity disclosure tests, URL-only boundary & fallback when unavailable | Pending |
| REQ-07 | 3 | QR image decode (`zxing-cpp` + `Pillow` `BytesIO`) + NPCI UPI URI/VPA tests + benign payment request control + 413/422 upload bomb/SVG rejection tests | Pending |
| REQ-08 | 3 | Indian phone validation & pattern tests + benign/unfamiliar customer-care number false-positive assertions | Pending |
| REQ-09 | 3 | Investment scam heuristic tests + benign financial/investment claim false-positive assertions | Pending |
| REQ-10, NFR-04 | 4 | Frontend component/unit tests: multi-channel submission, heuristic score framing, verified vs AI cue separation, consent disclosure UI | Pending |
| REQ-11 | 4 | Victim Assistance Hub UI tests: `1930`, `cybercrime.gov.in`, verified official bank channel guidance (no invented numbers), evidence checklist, non-authority disclaimer | Pending |
| REQ-12, NFR-01..05 | 5 | Labelled synthetic/anonymised dataset FP/FN evaluation across all analyzers, security/privacy audit tests (zero-PII logs, no DB/history), E2E demo & clean build | Pending |

---

*Last updated: 2026-12-18*
