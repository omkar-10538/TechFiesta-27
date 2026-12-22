# ScamShield Known Limitations

1. **No Authoritative Reputation or Registry Lookups**
   - **Phone Scanner:** Cannot verify real-world caller identity or confirm whether a phone number belongs to a known scammer (no telecom/DND/crowd-sourced spam API).
   - **UPI Scanner:** Cannot verify real-world ownership or merchant legitimacy of a UPI ID (`pa`) via NPCI or banks.
   - **Investment Scanner:** Cannot query SEBI's live intermediary registry to confirm whether a claimed registration number or company is genuinely registered.
   - **URL Scanner:** Performs offline structural/lexical analysis only; does not query live threat-intelligence feeds (`ENABLE_WEB_RISK` is disabled by default) or visit target pages.

2. **Deterministic Rule & Language Scope**
   - Detection rules focus on English and common Hindi (Devanagari) / Hinglish scam patterns. Novel phrasing, obfuscated slang, or other regional languages may not trigger deterministic rules.
   - Automated indicators highlight risk signals and are not confirmed proof of fraud.

3. **Gemini AI Explanation Layer**
   - Automated tests use mocked `google-genai` responses; live Gemini output quality and latency require manual verification with a real `GEMINI_API_KEY` in `backend/.env` (see `MANUAL_VERIFICATION.md`).
   - Gemini explanations are stateless and single-turn; if the API is unconfigured, timed out, or rate-limited, ScamShield falls back to deterministic results only.

4. **Deployment & Abuse Controls**
   - No built-in per-IP rate limiting or authentication on the FastAPI endpoints; an API gateway or reverse-proxy rate limiter should be placed in front of the backend in production.
