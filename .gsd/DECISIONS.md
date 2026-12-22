# DECISIONS.md — Architecture Decision Records

> **Purpose**: Log significant technical decisions and their rationale.

---

## Decisions

## [DECISION-001] Official `google-genai` SDK with `gemini-3.8-flash` Default and Evidence Grounding

**Date**: 2026-12-18
**Status**: Accepted

### Context
ScamShield requires AI-powered plain-language scam explanations with structured JSON output, low latency, and reliable behavior when API keys are missing or rate-limited.

### Decision
Use the official `google-genai` Python SDK with Pydantic v2 `response_schema`, configurable `GEMINI_MODEL` defaulting to `gemini-3.8-flash`, bounded timeouts/retries, and a mandatory deterministic-first pipeline where Gemini may only explain and cite verified indicator IDs from the deterministic engine (with automatic deterministic fallback).

### Rationale
The legacy `google-generativeai` package reached EOL on Nov 30, 2025. Separating deterministic indicator generation from LLM explanation prevents hallucinated evidence, preserves high-confidence safety rules, and guarantees 100% uptime in fallback mode.

### Consequences
- Requires verifying `gemini-3.8-flash` availability against the active API endpoint during Phase 1.
- Adds a small backend grounding validation step after every Gemini response.

### Alternatives Considered
- `google-generativeai` (deprecated EOL)
- LLM-first classification without deterministic grounding (unacceptable hallucination & availability risk)

---

## [DECISION-002] `zxing-cpp` + `Pillow` Primary QR Decoder with Optional OpenCV Fallback

**Date**: 2026-12-18
**Status**: Accepted

### Context
ScamShield must decode UPI QR images on Windows 11 x64 + Python 3.14.7 safely, without disk persistence or DoS vulnerabilities.

### Decision
Use `zxing-cpp` + `Pillow` reading from bounded in-memory `io.BytesIO` streams (5 MB cap, 16 MP pixel cap, `PNG/JPEG/WEBP` allowlist, SVG rejected). Keep `opencv-python-headless` as an optional fallback only, not a mandatory dependency.

### Rationale
`zxing-cpp` ships `cp314-win_amd64` wheels, accepts `PIL.Image` directly without NumPy/OpenCV bloat, and handles dense/skewed UPI QR codes far better than `pyzbar` or standard OpenCV `QRCodeDetector`.

### Consequences
- Core backend dependencies stay lightweight and clean on Windows 11 + Python 3.14.7.
- Curved/warped QR edge cases without optional OpenCV installed may return a "please upload a clearer/flatter QR image" prompt instead of secondary unwarping.

### Alternatives Considered
- `pyzbar` (`0.1.9`, stale, Windows DLL friction, weak on dense QRs)
- Mandatory `opencv-python-headless` + `numpy` (~70–90 MB extra install weight)

---

## [DECISION-003] Offline-First URL Analysis with Optional Disabled-by-Default Google Web Risk

**Date**: 2026-12-18
**Status**: Accepted

### Context
ScamShield must detect lookalike domains, homographs, and typosquatting safely without visiting suspicious URLs or leaking user PII to third parties.

### Decision
Perform all structural, `idna` punycode, `unicodedata` mixed-script homograph, `tldextract(suffix_list_urls=())` offline PSL, and `rapidfuzz` brand-similarity checks locally with zero outbound network calls. Integrate Google Cloud Web Risk strictly as an optional provider disabled by default (`ENABLE_WEB_RISK=false`), transmitting URLs only (never messages/PII) and displaying explicit disclosure when enabled.

### Rationale
Google Safe Browsing is restricted to strictly non-commercial usage, whereas Web Risk supports commercial/broader deployment. Keeping Web Risk optional and disabled by default maximizes user privacy and offline resilience.

### Consequences
- Zero external API dependency required for core URL scanning.
- Clear privacy boundary and user disclosure whenever Web Risk is explicitly enabled.

### Alternatives Considered
- Always-on Safe Browsing / Web Risk (privacy leakage and licensing/quota dependency)
- Live HTTP/WHOIS fetching of submitted URLs (SSRF and attacker-notification risks)

---

## [DECISION-004] Stateless Zero-Retention Architecture for v1 MVP

**Date**: 2026-12-18
**Status**: Accepted

### Context
Users submit sensitive financial messages, phone numbers, URLs, and payment QR codes.

### Decision
Process all requests statelessly in memory with no database, no user accounts/login, no scan history, no voice processing, no screenshot OCR, and masked identifiers in operational logs.

### Rationale
Minimizes attack surface, protects user privacy by design, and focuses hackathon effort on detection accuracy, explainability, and victim assistance.

### Consequences
- Users cannot view past scans across refreshes (acceptable non-goal for v1).
- Zero PII-at-rest compliance risk.

---

*Last updated: 2026-12-18*
