# ScamShield Hackathon Demonstration Guide

## 1. Startup Instructions

**Terminal 1 – Backend (FastAPI):**
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```
Confirm `http://127.0.0.1:8000/health` returns `"status": "ok"` with all 5 modules `"active"`.

**Terminal 2 – Frontend (React + Vite):**
```powershell
cd frontend
npm run dev
```
Open `http://localhost:5173`.
- Optional: Set `GEMINI_API_KEY` and `GEMINI_MODEL=gemini-3.8-flash` in `backend/.env` before starting the backend to showcase live Gemini explanations.
- If `GEMINI_API_KEY` is omitted, ScamShield demonstrates its deterministic fallback (`AI UNAVAILABLE`) while still producing full risk scores, indicators, and recommendations.

---

## 2. Six-Step Judge Demo Flow (Fictional Examples Only)

### Step 1: Message Scanner – Fake KYC Message
- Click **Message Scanner** → **Load example** → **Analyze threat**.
- **Built-in input:** `"URGENT: Your bank account will be blocked today. Update your KYC immediately at https://kyc-update.example"`
- **Observed Result:** `95/100` (**CRITICAL RISK**), 4 verified indicators (`url_phishing_structure`, `account_block_threat`, `kyc_urgent_action_prompt`, `urgency_threat_language`), defanged URL (`hxxps://kyc-update.example`), and actionable recommendations.

### Step 2: URL Scanner – Suspicious Banking URL
- Click **URL Scanner** → **Load example** → **Analyze threat** (or paste `https://www.sbi.co.in.verify-account.top/login?otp=123456`).
- **Built-in input:** `"https://secure-bank-verify.example/login"`
- **Observed Result:** `34/100` (**MEDIUM RISK**) with **URL structure breakdown** (defanged URL, registered domain, never visited/fetched). Using the lookalike subdomain `.top` example yields **CRITICAL RISK**.

### Step 3: QR & UPI Scanner – Fictional Suspicious Payment URI / QR
- Click **QR & UPI Scanner** → **Load example** → **Analyze threat** (or upload a PNG/JPEG QR code).
- **Built-in input:** `"upi://pay?pa=refund-demo@example&am=4999&cu=INR"`
- **Observed Result:** `54/100` (**HIGH RISK**), **Parsed UPI payment details (identity unverified)** card, refund-scam warning ("you never need a PIN to receive money or refunds"), and epistemic identity notice.

### Step 4: Phone Scanner – Impersonation & OTP Scam
- Click **Phone Scanner** → **Load example** → **Analyze threat**.
- **Built-in input:** `+91 98765 43210` (`IN`), `"A caller claiming to be bank support asked me to share my OTP to avoid account blocking."`
- **Observed Result:** `100/100` (**CRITICAL RISK**), **Phone number metadata** (`MOBILE`, `India (IN) • +91`), and 3 verified indicators (`phone_otp_pin_request`, `phone_impersonation`, `phone_account_threat`).
- **Quick contrast:** Clear the description and scan `+91 98200 11223` alone → `0/100` (**LOW RISK**), showing unfamiliar numbers are not falsely flagged.

### Step 5: Investment Scanner – Guaranteed-Return Pitch
- Click **Investment Scanner** → **Load example** → **Analyze threat**.
- **Built-in input:** `"Invest ₹5,000 today and receive guaranteed ₹50,000 in 7 days. Limited slots available!"`, Platform: `Telegram`, Claimed company: `AlphaWealth VIP Signals`.
- **Observed Result:** `85/100` (**CRITICAL RISK**), 3 verified indicators (`inv_short_period_high_return`, `inv_telegram_whatsapp_vip`, `inv_limited_slots`).

### Step 6: Victim Assistance – Reporting Guidance & Helpline 1930
- Click **Already affected? Get help** (or **Victim Assistance** in the sidebar).
- Show the emergency banner with **Call 1930** (`tel:1930`), **Report cybercrime** (`https://cybercrime.gov.in`), the 4 immediate recovery steps, and the non-authority disclaimer.

---

## 3. Judge-Friendly Result Presentation Checklist
Every scanner presents:
1. **Risk Score (0–100)** in a color-coded ring and **Risk Level** badge (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
2. **Verified detection indicators** with severity, weight, plain-language explanation, and exact matched evidence chips.
3. **Module-specific metadata** (defanged URLs, UPI fields, QR decode info, phone region/type) with clear epistemic boundaries.
4. **AI Explanation & Context** (`AI ACTIVE` with grounded explanations + contextual observations, or `AI UNAVAILABLE` deterministic fallback).
5. **Recommended actions** in plain language.

---

## 4. Troubleshooting
- **Backend unreachable:** Confirm `uvicorn` is running on `127.0.0.1:8000` and `CORS_ORIGINS` includes `http://localhost:5173`.
- **AI shows `AI UNAVAILABLE`:** Ensure `GEMINI_API_KEY` is set in `backend/.env` and restart `uvicorn`; deterministic results remain fully functional either way.
- **QR upload rejected:** Use a PNG or JPEG image under 5 MB.
