# ScamShield Scanner Validation Report

## 1. Real-World Scenario Coverage (`backend/tests/test_real_world_validation.py`)
All five scanners and the risk-scoring engine were validated against realistic Indian scam and benign scenarios:

- **Message Scanner:** Fake KYC update (`HIGH`/`CRITICAL`), bank account blocking threat (`HIGH`/`CRITICAL`), OTP sharing request (`MEDIUM`+), fake lottery + upfront processing fee (`HIGH`/`CRITICAL`), normal bank debit notification with safety advisory (`LOW`), normal personal chat (`LOW`, `0/100`).
- **URL Scanner:** Suspicious banking lookalike URL (`HIGH`/`CRITICAL`), raw IP address URL (`HIGH`/`CRITICAL`), misleading subdomain URL (`HIGH`/`CRITICAL`), legitimate HTTPS government URL (`LOW`, `0/100`), suspicious percent-encoded URL with external redirect (`> 0`).
- **QR & UPI Scanner:** Valid UPI payment URI (`LOW`, `is_valid_structure=True`), malformed UPI URI (`is_valid_structure=False`, `> 0`), QR PNG containing refund-lure UPI URI (`HIGH`/`CRITICAL`), invalid/corrupt image bytes (`QrProcessingError`), benign Wi-Fi QR code (`LOW`).
- **Phone Scanner:** Fake bank employee claim (`>= 30`), OTP demand (`>= 40`), account suspension threat (`>= 30`), normal delivery call (`LOW`), unknown valid Indian number with no suspicious behaviour (`LOW`, `0/100`).
- **Investment Scanner:** Guaranteed 5x returns (`HIGH`/`CRITICAL`), fake SEBI registration + personal bank transfer (`CRITICAL`), Telegram VIP intraday stock tips (`HIGH`/`CRITICAL`), Ponzi/binary referral scheme (`>= 30`), legitimate educational mutual-fund/CAGR text (`LOW`, `0/100`).

## 2. Issues Found & Fixed During Validation
1. **Message Scanner lottery exclamation mark gap:** `_LOTTERY_PRIZE_RE` in `backend/app/services/message_analysis.py` used `[^.!?\n]{0,40}`, which stopped at `!` in `"Congratulations! You won..."`. Updated to `[!,\s]{1,5}[^\n?]{0,45}` so real-world lottery lures with exclamation marks are detected alongside upfront fees.
2. **Investment Scanner multi-word stock tip gap:** `inv_fake_stock_advisory` in `backend/app/services/investment_analysis.py` missed `"jackpot intraday stock tips"`. Updated to match `jackpot\s*(?:intraday\s*)?(?:stock\s*)?(?:calls?|tips?|trades?)`.

## 3. Risk Scoring & Gemini Grounding Invariants
- Verified `classify_risk` across `0..104` matches `RISK_THRESHOLDS` (`0–24 LOW`, `25–49 MEDIUM`, `50–74 HIGH`, `75–100 CRITICAL`) and clamps to `[0, 100]`.
- Verified `enrich_with_gemini_explanation` cannot override `risk_score`, downgrade `CRITICAL` risk, or inject unverified indicator IDs.
- Verified fallback behaviour for missing API key, invalid credentials (401/403), timeout, HTTP 429 rate limiting, and invalid JSON.

## 4. Automated Test Execution Summary
- **Backend (`.\.venv\Scripts\python.exe -m pytest`):** **157 passed** in 2.93s (10 test files covering all 5 scanners, scoring, health/config, Gemini explainer, and real-world validation).
- **Frontend build (`npm run build`):** `tsc -b && vite build` succeeded in 1.53s.
- **Frontend lint (`npm run lint`):** `eslint .` exited with code 0.
