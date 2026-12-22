# ScamShield Demo Test Cases (Fictional)

All inputs below are fictional and safe for live demonstration.

---

## 1. Message Scanner (`POST /api/v1/analyze/message`)

| Case | Fictional Input | Expected Risk Level | Key Expected Indicators |
| :--- | :--- | :--- | :--- |
| **Built-in Example (Fake KYC)** | `URGENT: Your bank account will be blocked today. Update your KYC immediately at https://kyc-update.example` | `CRITICAL` (95/100) | `url_phishing_structure`, `account_block_threat`, `kyc_urgent_action_prompt`, `urgency_threat_language` |
| **Lottery + Processing Fee** | `Congratulations! You won a Rs 25,00,000 lottery prize. Pay Rs 1,999 processing fee to claim.` | `HIGH` / `CRITICAL` | `lottery_prize_lure`, `upfront_fee_payment` |
| **Benign Personal Chat** | `Hi, let's meet at 6 pm near MG Road metro station.` | `LOW` (0/100) | None |

---

## 2. URL Scanner (`POST /api/v1/analyze/url`)

| Case | Fictional Input | Expected Risk Level | Key Expected Indicators |
| :--- | :--- | :--- | :--- |
| **Built-in Example** | `https://secure-bank-verify.example/login` | `MEDIUM` (34/100) | `url_credential_host_keywords`, `url_credential_path_combo` |
| **Misleading Subdomain + OTP Param** | `https://www.sbi.co.in.verify-account.top/login?otp=123456` | `CRITICAL` | Brand impersonation, suspicious TLD (`.top`), sensitive query param (`otp`) |
| **Legitimate Government Site** | `https://www.rbi.org.in/Scripts/FAQView.aspx` | `LOW` (0/100) | None |

---

## 3. QR & UPI Scanner (`POST /api/v1/analyze/upi` & `/qr`)

| Case | Fictional Input | Expected Risk Level | Key Expected Indicators |
| :--- | :--- | :--- | :--- |
| **Built-in Example (Refund Lure)** | `upi://pay?pa=refund-demo@example&am=4999&cu=INR` | `HIGH` (54/100) | `upi_refund_or_prize_lure`, `upi_missing_payee_name` |
| **Malformed UPI URI** | `upi://pay?pn=NoVpaGiven&am=invalid` | `MEDIUM`+ | Invalid/incomplete UPI structure |
| **Valid Merchant UPI** | `upi://pay?pa=merchant@okicici&pn=LocalStore&am=250&cu=INR` | `LOW` | None (`is_valid_structure: true`) |

---

## 4. Phone Scanner (`POST /api/v1/analyze/phone`)

| Case | Fictional Input | Expected Risk Level | Key Expected Indicators |
| :--- | :--- | :--- | :--- |
| **Built-in Example (Fake Bank + OTP)** | Phone: `+91 98765 43210`, Country: `IN`, Desc: `A caller claiming to be bank support asked me to share my OTP to avoid account blocking.` | `CRITICAL` (100/100) | `phone_otp_pin_request`, `phone_impersonation`, `phone_account_threat` |
| **Unfamiliar Number (No Scam Cues)** | Phone: `+91 98200 11223`, Country: `IN`, Desc: `Unknown number, missed call.` | `LOW` (0/100) | None (not flagged solely for unfamiliarity) |
| **International Number (Benign)** | Phone: `+1 415 555 2671`, Desc: `""` | `LOW` (10/100) | `phone_international_number` |

---

## 5. Investment Scanner (`POST /api/v1/analyze/investment`)

| Case | Fictional Input | Expected Risk Level | Key Expected Indicators |
| :--- | :--- | :--- | :--- |
| **Built-in Example** | Offer: `Invest ₹5,000 today and receive guaranteed ₹50,000 in 7 days. Limited slots available!`, Platform: `Telegram`, Company: `AlphaWealth VIP Signals` | `CRITICAL` (85/100) | `inv_short_period_high_return`, `inv_telegram_whatsapp_vip`, `inv_limited_slots` |
| **Fake SEBI + Personal Transfer** | Offer: `SEBI registered advisor promising 100% sure-shot profit. Transfer to personal bank account.` | `CRITICAL` | `inv_sebi_impersonation`, `inv_personal_account_transfer`, `inv_guaranteed_returns` |
| **Legitimate Financial Education** | Offer: `For educational purposes: diversified mutual funds have historically delivered 12% CAGR, subject to market risk and never guaranteed.` | `LOW` (0/100) | None |
