# ScamShield Deployment Readiness Guide

This document outlines the configuration and infrastructure requirements for deploying ScamShield safely. No public deployment has been performed; this guide is for deployment preparation.

---

## 1. Architecture Overview
- **Backend:** Stateless FastAPI service (`backend/app/main.py`) with zero persistent database storage.
- **Frontend:** Static React + Vite SPA (`frontend/dist/` after `npm run build`).
- **AI Layer:** Server-side `google-genai` integration (`backend/app/services/gemini_explainer.py`) with automatic deterministic fallback.

---

## 2. Backend Hosting Requirements
- **Runtime:** Python 3.11+ with dependencies from `backend/requirements.txt` (`uvicorn`, `fastapi`, `pydantic`, `google-genai`, `zxing-cpp`, `pillow`, `tldextract`, `phonenumbers`).
- **Start command:**
  ```bash
  uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 2
  ```
- **Health check:** `GET /health` or `GET /api/v1/health` (returns HTTP `200` with `"status": "ok"` and all 5 modules `"active"`).

---

## 3. Frontend Hosting Requirements
- **Build command:** `npm run build` (outputs static assets to `frontend/dist/`).
- **Hosting:** Any static host or CDN (e.g., Cloudflare Pages, Vercel, Nginx, or S3+CloudFront).
- **Build-time variable:**
  - `VITE_API_BASE_URL`: Set to the public HTTPS URL of the backend API (e.g., `https://api.scamshield.example`).
  - **Never** set `GEMINI_API_KEY` or any secret in `VITE_*` variables.

---

## 4. Environment Variables (Backend Only)
Configure these strictly on the backend host / secret manager (never commit `.env`):
```env
GEMINI_API_KEY=<server-side-secret>
GEMINI_MODEL=gemini-3.8-flash
GEMINI_TIMEOUT_SECONDS=15
GEMINI_OUTER_TIMEOUT_SECONDS=18.0
CORS_ORIGINS=https://scamshield.example
LOG_LEVEL=INFO
ENABLE_WEB_RISK=false
```

---

## 5. CORS, HTTPS, Upload Limits & Rate Limiting
- **CORS (`CORS_ORIGINS`):** Replace localhost origins with the exact HTTPS frontend origin(s). `allow_credentials` is `False`; only `GET`, `POST`, `OPTIONS` and `Content-Type`, `Accept` headers are allowed.
- **HTTPS:** Terminate TLS at the load balancer / reverse proxy (e.g., Nginx, Caddy, Cloudflare) and redirect HTTP to HTTPS.
- **File Upload Limits:**
  - Application enforces `MAX_QR_IMAGE_BYTES = 5 MB` (`5 * 1024 * 1024` bytes) and `MAX_QR_PIXELS = 16,000,000`.
  - Configure the reverse proxy (`client_max_body_size 6m;` in Nginx) to reject oversized bodies early.
- **Reverse-Proxy Rate Limiting:**
  - ScamShield has no built-in per-IP rate limiter or user auth. Configure rate limiting at the reverse proxy / API gateway (e.g., `limit_req_zone` in Nginx or WAF rules on `/api/v1/analyze/*`) to protect Gemini quota and prevent abuse.
