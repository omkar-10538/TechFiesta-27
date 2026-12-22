# ScamShield – Manual Verification Guide

This guide explains how to run ScamShield locally, test all five scanner modules, verify live Gemini AI explanations, and verify deterministic fallback when Gemini is unavailable.

---

## 1. Configure `GEMINI_API_KEY` (Backend Only)

1. Copy the environment template:
   ```powershell
   Copy-Item backend\.env.example backend\.env
   ```
2. Open `backend/.env` and set your server-side Gemini credentials:
   ```env
   GEMINI_API_KEY=your_real_gemini_api_key_here
   GEMINI_MODEL=gemini-3.8-flash
   GEMINI_TIMEOUT_SECONDS=15
   GEMINI_OUTER_TIMEOUT_SECONDS=18.0
   CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
   ```
3. **Security rule**: Never place `GEMINI_API_KEY` in `frontend/.env`, any `VITE_*` variable, or frontend source files, and never commit `backend/.env`.

---

## 2. Start Backend & Frontend

**Terminal 1 – Backend (FastAPI):**
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```
Verify health at `http://127.0.0.1:8000/health` — all five modules (`message`, `url`, `qr`, `phone`, `investment`) should report `"active"`.

**Terminal 2 – Frontend (Vite + React):**
```powershell
cd frontend
npm run dev
```
Open `http://localhost:5173` in your browser.

---

## 3. Test Each Scanner

For each scanner below, click **Analyze threat** and verify the risk score, risk level badge, **Verified detection indicators** with evidence chips, **AI Explanation & Context**, and **Recommended actions**:

1. **Message Scanner** (`POST /api/v1/analyze/message`)
   - Click **Load example** (`URGENT: Your bank account will be blocked today...`).
   - Expected: `CRITICAL` risk, indicators for urgency, account-blocking threat, and suspicious URL.
2. **URL Scanner** (`POST /api/v1/analyze/url`)
   - Click **Load example** (`https://secure-bank-verify.example/login`) or test `https://www.sbi.co.in.evil.xyz/verify?otp=123456`.
   - Expected: `HIGH`/`CRITICAL` risk, defanged URL (`hxxps://...`), and **URL structure breakdown** card.
3. **QR & UPI Scanner** (`POST /api/v1/analyze/qr` & `POST /api/v1/analyze/upi`)
   - Click **Load example** (`upi://pay?pa=refund-demo@example&am=4999&cu=INR`) or upload a PNG/JPEG QR image.
   - Expected: Parsed UPI details card, refund-lure indicator, and epistemic identity note.
4. **Phone Scanner** (`POST /api/v1/analyze/phone`)
   - Click **Load example** (`+91 98765 43210` + fake bank support asking for OTP).
   - Expected: `CRITICAL` risk and **Phone number metadata** card (`MOBILE`, `IN`, `+91`).
   - Also test `+91 98765 43210` with `"Unknown number, missed call"` -> expected `LOW` risk (`0/100`).
5. **Investment Scanner** (`POST /api/v1/analyze/investment`)
   - Click **Load example** (`Invest ₹5,000 today and receive guaranteed ₹50,000 in 7 days...`, Platform: `Telegram`).
   - Expected: `CRITICAL` risk with indicators for guaranteed returns, short timeframe, and Telegram VIP channel.
   - Also test educational text (`"Compound interest in diversified index funds is subject to market risk and never guaranteed."`) -> expected `LOW` risk (`0/100`).

---

## 4. Verify Live Gemini Response

With a valid `GEMINI_API_KEY` in `backend/.env`:
1. Run any scan above.
2. In the **AI Explanation & Context** box:
   - Status pill reads `AI ACTIVE • gemini-3.8-flash` (or your configured `GEMINI_MODEL`).
   - Plain-language summary appears.
   - **Why these verified indicators matter** lists only indicator IDs that match the **Verified detection indicators** above.
   - **AI contextual observations (not verified facts)** appears separately from verified indicators.
   - For `CRITICAL` scans, the deterministic `CRITICAL` risk level and score remain unchanged.

---

## 5. Verify Deterministic Fallback (Gemini Unavailable)

1. Temporarily clear `GEMINI_API_KEY=` in `backend/.env` (or set an invalid key) and restart the backend.
2. Run any scan (e.g., Message Scanner example).
3. Expected:
   - The scan still returns HTTP `200` without failing.
   - Deterministic `risk_score`, `risk_level`, **Verified detection indicators**, and **Recommended actions** are all intact.
   - The **AI Explanation & Context** box displays `AI UNAVAILABLE` and a clear fallback message confirming deterministic findings remain active.
