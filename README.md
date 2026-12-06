# ScamShield AI (VerityCheck 2.0)

**ScamShield AI (VerityCheck 2.0)** is a full-stack, explainable digital scam, phishing, website, email, QR-code, and incident-response security assistant built with React 19, TypeScript, Tailwind CSS v4, Express.js, and Google Gemini (`@google/genai`).

Rather than acting as an opaque classifier, VerityCheck explains *what* is suspicious, highlights *which* exact words or domain segments triggered warnings, identifies psychological manipulation tactics, inspects email headers and QR payloads safely, and provides calm, prioritized incident recovery guidance.

---

## Features

1. **Explainable AI Scam Analyzer (`POST /api/analyze`):**
   - Multi-channel inspection for SMS/chat **Messages**, **Emails**, **URLs**, **Offers**, and **Screenshots** (`PNG`, `JPEG`, `WebP` up to 5 MB).
   - Evaluates across 14 scam families and 8 psychological manipulation tactics (*Artificial Urgency*, *Fear & Intimidation*, *Authority Impersonation*, *Greed & Unrealistic Rewards*, *Emotional Manipulation*, *Scarcity & Time Pressure*, *Secrecy & Isolation*, *Trust Exploitation*).
   - Separates **Risk Score** (`0–100`), **Model Confidence** (`Low` | `Medium` | `High`), and **Evidence Strength** (`Weak` | `Moderate` | `Strong`) with a 7-factor scoring breakdown and inline phrase highlighting.
2. **Website Intelligence & SSRF-Hardened URL Scanner (`POST /api/inspect-url`):**
   - Public Suffix List (`tldts`) domain parsing distinguishing `example.com`, `example.co.uk`, `bank.example.co.in`, and subdomain spoofs (`login.example.com.evil.test`).
   - Visual domain structure diagram, Punycode/IDN decoding, URL shortener detection, brand impersonation & typosquatting detection, and redirect-query inspection.
   - SSRF & DNS-rebinding protection blocking non-HTTP(S) schemes, `localhost`, internal hostnames, private/link-local/reserved IPv4 & IPv6 ranges (including IPv4-mapped hex IPv6), IP-pinned `HEAD` redirect probes, and optional Google Safe Browsing / Web Risk, DNS, RDAP, and TLS metadata checks (always displaying `"Not Verified"` / `"Unknown"` rather than `"Safe"` when unverified).
3. **Email Forensics & Header Analyzer (`EMAIL` channel):**
   - Supports email body, subject, display name, sender address, Reply-To address, raw email headers, pasted full email source (no Gmail/OAuth login required), and metadata-only attachment inspection.
   - Detects display-name spoofing, free-webmail impersonation, Punycode sender domains, Reply-To / Return-Path mismatches (without labeling mismatch alone as fraud), `SPF` / `DKIM` / `DMARC` (`Pass` / `Fail` / `Neutral` / `None` / `Unknown` / `Not Provided`), `Received` hops, and risky attachment extensions/MIME mismatches.
4. **QR Code Security Scanner (`POST /api/scan-qr`):**
   - Decodes single or multiple QR codes from `PNG`, `JPEG`, or `WebP` images (`sharp` + `jsQR`) with MIME, size, and dimension validation.
   - Passes URL QR payloads to Website Intelligence and parses UPI/cryptocurrency payment URIs (payee name, VPA/address, amount, currency, description, scam lures) with explicit warnings that QR scanning never verifies a merchant or initiates payment.
5. **Scam Recovery Assistant (`POST /api/incident-response` & `POST /api/follow-up`):**
   - Calm, non-blaming emergency intake across 10 incident scenarios, calibrated into `Informational`, `Moderate`, `High`, or `Critical` severity.
   - Interactive recovery checklist, verified India reporting guidance (`https://cybercrime.gov.in/` and `1930`), secret redaction, and a copyable secret-free incident summary report.
6. **Scam Intelligence & Security Analytics Dashboard:**
   - Interactive Recharts visualizations (risk distribution, category counts, daily analysis trends, content-type comparisons), persisted completed safety actions, date/category/risk filters, and privacy-safe CSV export (excluding raw private message text).
7. **Multilingual & Code-Mixed Detection:**
   - Automatically detects **English**, **Hindi**, **Kannada**, **Tamil**, **Telugu**, and code-mixed formats (**Hinglish**, **Kannada-English**, **Tamil-English**, **Telugu-English**) across native scripts and Romanized text.
   - Supports an **Explanation Language** selector with original-vs-translated comparison while keeping verbatim evidence quotes intact.
8. **Scam Tactics Library & Recent Checks:**
   - Educational scam pattern cards with one-click test scenarios and browser-local check history (`localStorage`, up to 30 records) with search and verdict filtering.

---

## Technology Stack

- **Frontend:** React 19, TypeScript, Tailwind CSS v4 (`@tailwindcss/vite`), Recharts, Lucide React, Vite (`React.lazy` code-split secondary views)
- **Backend:** Node.js, Express.js, `@google/genai` (server-side Gemini calls), `tldts` (PSL parser), `sharp` + `jsqr` (QR decoding)
- **Testing:** Node.js test runner (`node:test`) via `tsx` (`qrcode` used in dev/test fixtures)

---

## Project Structure

```text
├── server.ts                        # Express app factory, rate limiter, security headers, API routes, Vite/static serving
├── server/
│   ├── analysisEngine.ts            # Prompt builder, Gemini schema, sender forensics, calibration & validation
│   ├── emailForensics.ts            # RFC header/source parser, SPF/DKIM/DMARC evaluator, attachment metadata checks
│   ├── incidentResponseEngine.ts    # Incident severity calibration, secret redaction, baseline emergency guidance
│   ├── multilingualDetector.ts      # Script + Romanized code-mixed language detection across 5 Indian languages
│   ├── qrScanner.ts                 # Multi-QR image decoder, payment URI & UPI inspector, QR risk classifier
│   └── urlIntelligence.ts           # PSL domain parser, brand impersonation, SSRF/DNS-rebinding guards, threat intel
├── src/
│   ├── App.tsx                      # Root workspace state, localStorage persistence, lazy view routing
│   ├── main.tsx                     # React entry point
│   ├── index.css                    # Tailwind CSS v4 theme and base dark styling
│   ├── types.ts                     # Shared TypeScript interfaces
│   ├── utils/
│   │   ├── incidentReport.ts        # Incident scenario definitions & secret-redacted incident report formatter
│   │   └── scamAnalytics.ts         # Local history aggregation, filtering, and privacy-safe CSV export helpers
│   ├── data/
│   │   └── scamReference.ts         # Built-in test scenarios and Scam Tactics Library content
│   └── components/
│       ├── Header.tsx               # Primary navigation header across all 6 workspaces
│       ├── SubmissionPanel.tsx      # Multi-channel submission form, language selectors, email headers, screenshot upload
│       ├── AssessmentReport.tsx     # Explainable risk report, phrase highlighting, translations, and follow-up UI
│       ├── EmailForensicsPanel.tsx  # Sender identity, SPF/DKIM/DMARC cards, headers, and attachment warnings UI
│       ├── WebsiteIntelligencePanel.tsx # Visual domain structure diagram, threat intel, and redirect chain UI
│       ├── QrScannerView.tsx        # QR image upload, preview, payment URI details, and QR findings UI
│       ├── RecoveryAssistant.tsx    # Calm emergency-response intake, interactive checklist, and incident report UI
│       ├── ScamIntelligenceDashboard.tsx # Recharts security analytics dashboard, filters, and CSV export UI
│       ├── TacticsLibrary.tsx       # Educational scam pattern reference cards
│       └── HistoryView.tsx          # Searchable/filterable local check archive
├── tests/
│   ├── analysisEngine.test.ts       # Explainable AI & 7-scenario calibration tests
│   ├── emailForensics.test.ts       # Email headers, auth parsing, spoofing, and attachment tests
│   ├── incidentResponse.test.ts     # Incident severity, India 1930 guidance, and secret redaction tests
│   ├── multilingualDetector.test.ts # Hindi/Kannada/Tamil/Telugu, code-mixed, and localization tests
│   ├── qrScanner.test.ts            # QR image validation, multi-QR decoding, URL & UPI scanning tests
│   ├── scamAnalytics.test.ts        # Analytics aggregation, filtering, and privacy-safe CSV tests
│   ├── serverEndpoints.test.ts      # Express HTTP endpoint, SSRF, validation, and rate-limit tests
│   └── urlIntelligence.test.ts      # PSL parsing, impersonation, SSRF protection, and redirect tests
├── .env.example
├── package.json
├── tsconfig.json
└── vite.config.ts
```

---

## Installation & Environment Variables

### Prerequisites
- **Node.js** v20+ (verified on Node.js v24)
- **npm**
- A **Google Gemini API Key**

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env.local` (or `.env`) and set values as needed:

| Variable | Required | Purpose |
| --- | --- | --- |
| `GEMINI_API_KEY` | Yes (for AI endpoints) | Server-side Gemini API key (`@google/genai`). Never exposed to the browser. |
| `PORT` | No | Express HTTP port (defaults to `3000`). |
| `APP_URL` | No | Hosted application URL (if deployed behind Cloud Run / reverse proxy). |
| `GOOGLE_SAFE_BROWSING_API_KEY` | No | Optional Google Safe Browsing v4 API key for Website Intelligence. |
| `GOOGLE_WEB_RISK_API_KEY` | No | Optional Google Web Risk API key (used if Safe Browsing key is unset). |
| `DISABLE_LIVE_URL_ENRICHMENT` | No | Set `"true"` to keep URL inspections strictly passive (no outbound DNS/RDAP/HEAD). |
| `RATE_LIMIT_WINDOW_MS` | No | API rate-limit sliding window in milliseconds (default `60000`). |
| `RATE_LIMIT_MAX` | No | Maximum `/api/*` requests per IP per window (default `60`). |

---

## Running Frontend, Backend, & Tests

### Development (Express + Vite HMR Middleware)
```bash
npm run dev
```
Open `http://localhost:3000`.

### Verification Checks
```bash
npm run lint    # TypeScript strict check (tsc --noEmit)
npm test        # Run all unit & HTTP endpoint tests (tsx --test tests/*.test.ts)
npm run build   # Build production frontend bundle into dist/
```

---

## API Documentation

All API routes are rate-limited (`429 Too Many Requests` with `Retry-After`) and protected with security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).

| Method & Path | Purpose | Key Request Fields | Key Response Fields |
| --- | --- | --- | --- |
| `GET /api/health` | Service readiness check | — | `status`, `geminiConfigured`, `safeBrowsingConfigured` |
| `POST /api/analyze` | Multi-modal scam, URL, email, and multilingual analysis | `channel`, `content`, `senderInfo`, `subject`, `image`, `emailMeta`, `inputLanguage`, `explanationLanguage` | `analysis`, `urlInspections`, `emailForensics`, `analyzedAt` |
| `POST /api/inspect-url` | Standalone Website Intelligence & SSRF-hardened URL scan | `url`, `live` (optional boolean) | `url`, `domain`, `riskScore`, `verdict`, `domainStructure`, `threatIntelligence`, `redirectAnalysis`, `indicators`, `brandImpersonation`, `recommendations`, `inspection` |
| `POST /api/scan-qr` | QR image decoding & URL/UPI payment inspection | `image: { mimeType, data }`, `live` | `decodingStatus`, `imageMetadata`, `codesFound`, `findings`, `overallRiskScore`, `overallVerdict`, `merchantWarning`, `aiAdvisory` |
| `POST /api/follow-up` | Contextual safety Q&A (or incident mode when `mode: "incident"`) | `question`, `originalContent`, `assessmentSummary`, `explanationLanguage` (or `mode: "incident", incident`) | `answer` (plus `plan` in incident mode) |
| `POST /api/incident-response` | Structured Scam Recovery Assistant plan | `incidentTypes`, `description`, `timeSinceIncident`, `sharedInfoTypes`, `moneyTransferred`, `stillHasAccountAccess`, `attackerHasDeviceAccess`, `countryRegion` | `plan` (`severity`, `severityReason`, `recoveryChecklist`, `reportingResources`, `evidenceToPreserve`, `disclaimer`), `answer` |

---

## Deployment Instructions

1. Install production and build dependencies:
   ```bash
   npm ci
   ```
2. Run checks and build the static frontend bundle:
   ```bash
   npm run lint
   npm test
   npm run build
   ```
3. Set `NODE_ENV=production` and configure `GEMINI_API_KEY` (plus optional threat-intel keys) in your hosting environment secrets (e.g., Cloud Run, Render, Railway, or VM behind HTTPS).
4. Start the server:
   ```bash
   npm start
   ```
   The Express server listens on `0.0.0.0:$PORT` and serves both `/api/*` and the compiled SPA from `dist/`.

---

## Known Limitations

- **Gemini Model Availability & API Key:** AI-powered endpoints (`/api/analyze`, `/api/follow-up`, `/api/incident-response`, and optional QR advisory) require a valid server-side `GEMINI_API_KEY` with access to `gemini-4-hydrogen`. Offline/deterministic forensics (`/api/inspect-url`, passive QR decoding, header parsing, analytics) operate without Gemini.
- **Threat Intelligence Coverage:** Live Google Safe Browsing / Web Risk checks require configuring optional API keys; otherwise those checks accurately report `"Not Verified"`. RDAP and TLS lookups depend on outbound network reachability and return `"Unknown"` / `"Unavailable"` on timeouts.
- **Client-Side Storage:** Analysis history (up to 30 checks) and completed action-checklist states are stored locally in browser `localStorage`; uploaded screenshot binary data is not persisted in `localStorage` to stay within browser quota limits.
- **In-Memory Rate Limiter:** The built-in `/api/*` rate limiter uses in-memory per-IP buckets suitable for single-instance deployments; multi-instance production deployments should add a shared store (e.g., Redis) or reverse-proxy rate limiting.
- **AI Translations:** Regional-language translations and localized safety explanations should be reviewed by a native speaker for critical financial or legal decisions.
