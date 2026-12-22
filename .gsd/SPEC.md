# SPEC.md — Project Specification

> **Status**: `FINALIZED`

## Vision
ScamShield is an India-first, AI-powered financial scam prevention web platform that helps everyday users analyze suspicious digital communications—SMS, WhatsApp messages, URLs, customer-care numbers, QR payment requests, and investment claims—and receive plain-language, indicator-backed risk assessments (Low, Medium, High, or Critical) alongside practical safety recommendations and actionable victim recovery guidance, while operating on a stateless, privacy-first architecture.

## Goals
1. **Multi-Channel Scam Detection (Modular Engine)** — Provide independent, testable detection modules for messages (SMS/WhatsApp), URLs, QR payment requests (image decode + UPI URI/VPA), phone numbers, and investment claims.
2. **Explainable AI & Deterministic Hybrid Analysis** — Combine deterministic Python heuristics/rules with Google Gemini API contextual analysis so every risk score is backed by identifiable indicators, communicates uncertainty honestly, and degrades gracefully if the Gemini API is unavailable.
3. **India-First Actionable Victim Assistance** — Deliver immediate, practical guidance for users who have already lost money or shared credentials, highlighting the 1930 national cybercrime helpline, `https://cybercrime.gov.in`, verified bank reporting channels, evidence preservation, and a clear non-authority disclaimer.
4. **Stateless Privacy-First FinTech MVP** — Ensure user submissions (messages, URLs, phone numbers, QR images) are processed in memory or deleted immediately after processing without persistent scan history, PII logging, or frontend credential exposure.

## Non-Goals (Out of Scope)
- User registration, login, accounts, or authentication flows.
- Persistent database storage or user scan history in the initial MVP.
- WhatsApp, Telegram, or SMS/call bots and browser extensions.
- Real-time SMS/call interception or automatic phone number blocking.
- Initiating, routing, or processing financial/UPI transactions or integrating directly with bank accounts.
- Automatically visiting or crawling submitted suspicious URLs.
- Labeling unfamiliar phone numbers as fraudulent based solely on unfamiliarity or prefix, or claiming guaranteed/definitive proof of fraud.

## Users
- **Everyday Digital Payment Users (India-first)**: Retail consumers using UPI, WhatsApp, SMS, and QR codes who encounter suspicious payment requests, fake KYC/bank alerts, fake customer-care numbers, or dubious investment offers.
- **Scam Victims Seeking Immediate Guidance**: People who have recently sent money or shared OTPs/credentials and need clear, immediate, non-overwhelming recovery steps and official reporting links.
- **Hackathon Evaluators & Future Maintainers**: Reviewers assessing explainability, security hygiene, modular architecture, and extensibility to other countries/regions later.

## Constraints
- **Frontend Stack**: React + Vite + TypeScript + Tailwind CSS (responsive, modern UI).
- **Backend Stack**: Python + FastAPI REST API with modular, independently testable detection services.
- **AI & Threat Intel**: Google Gemini API via server-side environment variables only (never exposed to frontend), with deterministic Python rule-based fallback; optional Google Safe Browsing / trusted reputation integrations only when credentials are configured.
- **Privacy & Security**: Stateless MVP; no storing submitted content or scan history by default; avoid logging sensitive submissions; mask sensitive identifiers where needed; delete temporary uploaded QR files immediately after processing; strict input validation.
- **Epistemic Safety**: Never treat an LLM response or heuristic score as definitive proof of fraud; communicate uncertainty clearly and display a clear disclaimer that ScamShield is an assistance tool, not an official fraud-reporting authority.

## Success Criteria
- [ ] Users can submit SMS/WhatsApp messages, URLs, QR images or UPI URIs/VPAs, phone numbers, and investment claims through a responsive React + Tailwind web UI and receive structured risk results (`Low`, `Medium`, `High`, `Critical`) with plain-language explanations and specific detected indicators.
- [ ] Detection pipeline operates in both Gemini-enabled mode and deterministic fallback mode (when `GEMINI_API_KEY` is absent or the API errors/times out) without crashing or leaking credentials.
- [ ] Uploaded QR images are decoded to extract UPI payment parameters, inspected for anomalies (e.g., collect/pay confusion, mismatched payee/amount/notes) without initiating payments, and temporary files are removed immediately after processing.
- [ ] URL and phone checks enforce safety boundaries (never fetching/visiting suspicious URLs; never flagging unfamiliar numbers as scams merely by unfamiliarity or prefix).
- [ ] Victim Assistance experience clearly guides users to call `1930`, report at `https://cybercrime.gov.in`, contact their bank via verified official channels, preserve transaction IDs/screenshots/messages, and displays the non-authority disclaimer.
- [ ] Unit and integration tests cover all modular detection engines, API endpoints, input validation, and fallback behavior.

## Technical Requirements

| Requirement | Priority | Notes |
|-------------|----------|-------|
| Message scam detection (SMS/WhatsApp) | Must-have | P1 priority; deterministic patterns + Gemini contextual analysis |
| Layered URL scanning | Must-have | P2 priority; structure, lookalike domain, HTTPS, curated patterns + optional Safe Browsing |
| Explainable AI risk assessment & fallback | Must-have | P3 priority; Low/Medium/High/Critical + indicator citations + uncertainty framing |
| India-first victim assistance hub | Must-have | P4 priority; 1930, cybercrime.gov.in, bank steps, evidence checklist, disclaimer |
| QR payment analysis (image + URI/VPA) | Must-have | P5 priority; decode image, parse `upi://pay?...`, inspect without initiating payments |
| Phone number checks | Must-have | P6 priority; Indian number validation, suspicious patterns, curated known indicators |
| Investment scam detection | Must-have | P7 priority; unrealistic returns, urgency, unregulated/impersonation signals |

---

*Last updated: 2026-12-18*
