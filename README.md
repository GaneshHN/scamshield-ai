# ScamShield AI (VerityCheck)

**VerityCheck (ScamShield AI)** is a full-stack, explainable digital scam, phishing, website, email, QR-code, and incident-response assistant built with React 19, TypeScript, Tailwind CSS v4, Express.js, and Google Gemini (`@google/genai`).

Instead of issuing an opaque score alone, VerityCheck identifies *why* content looks risky or benign, grounds quotes verbatim in the user's submission, inspects URLs and QR codes without opening dangerous destinations, and provides calm incident recovery guidance.

---

## Key Features

1. **Explainable Multi-Channel Analyzer (`POST /api/analyze`):**
   - Inspects **Messages**, **Emails**, **URLs**, **Offers**, and **Screenshots** (`PNG`, `JPEG`, `WebP` <= 5 MB).
   - Evaluates across 14 scam families and 8 psychological manipulation tactics with separated **Risk Score** (`0–100`), **Model Certainty** (`Low` | `Medium` | `High`), and **Evidence Strength** (`Weak` | `Moderate` | `Strong`).
2. **Interactive Hackathon Demo Mode (`Demo Mode` tab, `GET /api/demo/qr-sample`):**
   - Organizes 8 synthetic demonstration scenarios (fake bank alert, WFH job scam, payment link, legitimate delivery notice, crypto pitch, executive impersonation, multilingual Hinglish lure, and synthetic UPI QR payment scam) with a 6-step guided walkthrough executing VerityCheck's real backend pipeline.
3. **Website Intelligence & SSRF-Hardened URL Scanner (`POST /api/inspect-url`):**
   - Public Suffix List (`tldts`) domain anatomy distinguishing real registered owners from brand subdomains, Punycode/IDN decoding, typosquatting checks, SSRF/DNS-rebinding defenses (blocking non-HTTP schemes, trailing-dot internal hosts, loopback, private/link-local IPv4 & IPv6), IP-pinned `HEAD` checks, and optional Google Safe Browsing / Web Risk / RDAP / TLS lookups (`"Not Verified"` when unconfigured).
4. **Email Forensics & Header Analyzer:**
   - Passive RFC header parsing (`SPF`, `DKIM`, `DMARC`, `Reply-To`, `Return-Path`, `Received` hops) and metadata-only attachment risk flags without requiring OAuth/Gmail login.
5. **QR Code Security Scanner (`POST /api/scan-qr`):**
   - Multi-QR image decoding (`sharp` + `jsQR`) for `PNG`/`JPEG`/`WebP` images, routing URL payloads to Website Intelligence and inspecting UPI/crypto payment URIs with explicit merchant-verification warnings.
6. **Scam Recovery Assistant (`POST /api/incident-response` & `POST /api/follow-up`):**
   - Non-blaming incident triage across 10 interaction scenarios, severity calibration (`Informational` to `Critical`), secret redaction (stripping OTPs/PINs/card patterns), verified India `1930` / `https://cybercrime.gov.in/` contacts, and a copyable secret-free summary report.
7. **Scam Intelligence & Benchmark Evaluation (`npm run eval`):**
   - Recharts telemetry over local browser check history plus a dedicated **Benchmark Evaluation** view presenting reproducible metrics from [`evaluation/benchmarkDataset.ts`](evaluation/benchmarkDataset.ts) and [`server/evaluationRunner.ts`](server/evaluationRunner.ts).
8. **Multilingual & Code-Mixed Support:**
   - Detects English, Hindi, Kannada, Tamil, Telugu, and Romanized/script-mixed forms (Hinglish, Kannada-English, Tamil-English, Telugu-English) with explanation language selection.

---

## Local Setup

### Prerequisites
- Node.js v20+ (verified on Node.js v24)
- npm

### Installation & Configuration
```bash
npm install
```
Copy `.env.example` to `.env.local` (or `.env`) and add your backend secrets (never expose `GEMINI_API_KEY` to client-side variables):
```env
GEMINI_API_KEY="YOUR_GEMINI_API_KEY"
```

### Run & Verify
```bash
npm run dev     # Start Express + Vite dev server on http://localhost:3000
npm run lint    # Strict TypeScript check (tsc --noEmit)
npm test        # Run automated unit & API tests (tsx --test tests/*.test.ts)
npm run eval    # Run 20-case benchmark evaluator -> evaluation/latest-report.{json,csv}
npm run build   # Build production frontend bundle to dist/
npm start       # Run production server (set NODE_ENV=production)
```

---

## Security & Hackathon Documentation
- Threat Model & Controls: [`docs/SECURITY_THREAT_MODEL.md`](docs/SECURITY_THREAT_MODEL.md)
- Presentation Guide, 3-Minute Demo Script, Slide Outline & Backup Plan: [`docs/HACKATHON_PRESENTATION.md`](docs/HACKATHON_PRESENTATION.md)

---

## Known Limitations
- Semantic detection on links-free messages and AI-generated recovery plans/translations require a valid server-side `GEMINI_API_KEY`.
- Optional Safe Browsing / Web Risk reputation checks require server API keys; otherwise they report `"Not Verified"`.
- Recent checks (up to 30 records, excluding binary screenshots) are persisted only in browser `localStorage`; server rate limiting is per-process in-memory.
- Benchmark numbers in [`evaluation/latest-report.json`](evaluation/latest-report.json) come from a 20-case synthetic test suite and do not represent real-world population statistics.
