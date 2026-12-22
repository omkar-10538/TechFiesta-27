# ScamShield Project Architecture

ScamShield is a stateless, privacy-first financial scam detection platform combining **deterministic rule-based detectors**, a **transparent risk-scoring engine**, and a **grounded Gemini AI explanation layer**.

---

## 1. High-Level System Architecture

```mermaid
flowchart TD
    UI["React + Vite Frontend (frontend/src/App.tsx)"]
    API["FastAPI Routes (/api/v1/analyze/*)"]
    DET["Deterministic Analyzers (Message, URL, QR/UPI, Phone, Investment)"]
    SCORE["Deterministic Risk Scoring Engine (scoring.py)"]
    GEM["Gemini AI Explainer (gemini_explainer.py)"]
    GAPI["Google GenAI SDK (Gemini API)"]

    UI -->|"HTTPS / JSON or Multipart QR"| API
    API --> DET
    DET -->|"Indicator[]"| SCORE
    SCORE -->|"AnalysisResponse (Score, Level, Indicators, Recommendations)"| GEM
    GEM -->|"Minimized, PII-stripped JSON"| GAPI
    GAPI -->|"Grounded JSON Explanation"| GEM
    GEM -->|"Unavailable Fallback on Error/Timeout/Missing Key"| API
    GEM -->|"Enriched AnalysisResponse"| API
    API -->|"Standardized JSON"| UI
```

---

## 2. Deterministic Detection, Scoring & Gemini Interaction

```mermaid
sequenceDiagram
    participant User as User / Browser
    participant API as FastAPI Route
    participant Detector as Deterministic Service
    participant Scorer as scoring.py
    participant Gemini as gemini_explainer.py

    User->>API: Submit scan input (validated by Pydantic)
    API->>Detector: Run offline analysis in memory
    Detector->>Scorer: Pass structured Indicator objects
    Scorer-->>Detector: Return capped score (0-100), RiskLevel, Breakdown, Recommendations
    Detector-->>API: Deterministic AnalysisResponse
    API->>Gemini: enrich_with_gemini_explanation(scanner_type, result)
    alt GEMINI_API_KEY configured & API succeeds
        Gemini->>Gemini: Build minimized payload (omit raw phone/VPA/message)
        Gemini->>Gemini: Validate returned indicator_ids against verified IDs
        Gemini-->>API: Attach ai_explanation (status="available")
    else Missing key, timeout, HTTP 429, auth error, or invalid JSON
        Gemini-->>API: Attach ai_explanation (status="unavailable")
    end
    API-->>User: Return AnalysisResponse (deterministic score & level unchanged)
```

---

## 3. Core Architectural Principles

1. **Deterministic First, AI Second:**
   - All risk scores (`0–100`), risk levels (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), indicators, and base recommendations are computed deterministically in `backend/app/services/scoring.py`.
   - Category weights are capped at `CATEGORY_WEIGHT_CAP = 45` with a `MULTI_CATEGORY_BONUS = 10` when multiple categories co-occur alongside a `HIGH`/`CRITICAL` signal.
   - Gemini **cannot** invent indicators, alter `risk_score`, or downgrade a `CRITICAL` result.
2. **Evidence Grounding:**
   - Every Gemini `indicator_explanation` must reference an exact `indicator_id` from the deterministic output; any hallucinated IDs are dropped.
   - AI-generated context (`contextual_observations`) is visually and structurally separated from verified deterministic findings.
3. **Privacy & Zero Retention:**
   - No database or persistent scan history exists.
   - `PrivacyFilter` in `backend/app/core/logging.py` redacts secrets and long numeric sequences.
   - URLs are never visited or resolved; QR images are decoded strictly in memory; raw phone numbers and UPI VPAs are omitted from Gemini prompts.
