# ScamShield AI (VerityCheck)

**ScamShield AI** is a full-stack digital scam, phishing, and social-engineering analysis application powered by Google Gemini (`@google/genai`), deterministic URL/sender forensics, and an explainable React + TypeScript security interface (**VerityCheck**).

Instead of acting as a black-box classifier, ScamShield AI explains *what* is suspicious, *which* exact phrases or URL structures triggered a warning, *what* psychological manipulation tactics are being used, and *what* concrete safety steps the user should take next.

---

## Features

- **Multi-Channel Threat Inspection:** Analyze SMS/chat messages, emails, standalone URLs, job/prize/marketplace offers, and uploaded screenshots (`PNG`, `JPEG`, `WebP` up to 5 MB).
- **14 Scam Detection Families:** Covers credential phishing, bank/payment impersonation, OTP/verification-code theft, fake job offers, crypto/investment scams, lottery/prize traps, romance scams, tech support scams, delivery/parcel scams, fake customer support, remote-access scams, advance-fee fraud, gift card manipulation, and social engineering.
- **Explainable AI & Psychological Manipulation Detection:**
  - Identifies manipulation techniques (*Artificial Urgency*, *Fear & Intimidation*, *Authority Impersonation*, *Greed & Unrealistic Rewards*, *Emotional Manipulation*, *Scarcity & Time Pressure*, *Secrecy & Isolation*, *Trust Exploitation*) with verbatim quoted evidence.
  - Highlights flagged phrases inline inside submitted text for click-to-inspect explanations.
  - Distinguishes **Risk Score** (`0–100`), **Model Confidence** (`Low` | `Medium` | `High`), and **Evidence Strength** (`Weak` | `Moderate` | `Strong`) with a 7-factor scoring breakdown.
- **Website Intelligence & SSRF-Hardened URL Scanner (`POST /api/inspect-url` + `POST /api/analyze`):**
  - Uses Public Suffix List (`tldts`) domain parsing so subdomains like `login.example.com.evil.test` never falsely indicate ownership by `example.com`.
  - Renders a visual domain structure diagram (`protocol`, `subdomain`, `registered domain`, `public suffix`, `path/query`).
  - Detects unencrypted `http://`, `@` userinfo tricks, raw IP hosts, Punycode/IDN homographs, URL shorteners, high-abuse TLDs, stacked subdomains, non-standard ports, credential lure keywords, redirect parameters, and brand impersonation/typosquatting.
  - Protects against SSRF and DNS rebinding by blocking non-HTTP(S) schemes, localhost, private/link-local/reserved IPv4 & IPv6 ranges, pinning TCP connections to validated public IPs, and revalidating every redirect hop.
  - Supports optional backend checks for Google Safe Browsing / Web Risk, DNS records, RDAP registration, and TLS certificate metadata—displaying `"Not Verified"` or `"Unknown"` (never `"Safe"`) when a provider cannot verify a domain.
  - Flags suspicious sender domains and free webmail accounts impersonating official organizations.
- **Actionable Guidance & Follow-Up Advisor:**
  - Interactive safety checklist, independent verification questions, optional safe verification reply drafts (automatically suppressed on `High Risk` verdicts), copyable summary reports, and a contextual AI follow-up advisor (`/api/follow-up`).
- **Multilingual Scam Detection & Localized Safety Assistant:**
  - Automatically detects **English**, **Hindi**, **Kannada**, **Tamil**, **Telugu**, and code-mixed formats (**Hinglish**, **Kannada-English**, **Tamil-English**, **Telugu-English**) without misclassifying code-mixed messages as English.
  - Lets users pick an **Input Language** (`Auto-detect` or explicit) and **Explanation Language** (`English`, `Hindi`, `Kannada`, `Tamil`, `Telugu`), keeping original verbatim suspicious excerpts intact alongside side-by-side text translations and localized safety instructions.
- **Scam Intelligence & Security Analytics Dashboard:**
  - Transforms local browser check history (`localStorage`) into interactive charts (`recharts`) for risk distribution, scam category counts, daily analysis trends, and content-type comparisons.
  - Tracks user activity insights (recent high-risk findings, most analyzed channels, and persisted completed safety actions) without exposing private message content.
  - Supports filters (`Last 7 Days`, `Last 30 Days`, `All Time`, `Category`, `Risk Level`) and privacy-safe CSV summary export (excluding private message text).
- **QR Code Scam & Phishing Detection (`POST /api/scan-qr`):**
  - Supports PNG, JPEG, and WebP QR code uploads (up to 5 MB) with file size, MIME, and dimension validation.
  - Decodes single or multiple QR codes per image (`sharp` + `jsQR`) without executing embedded instructions or navigating to destinations.
  - Routes extracted URLs through the Website Intelligence engine and inspects UPI/cryptocurrency payment URIs (payee name, VPA/address, amount, currency, description, scam lures) with explicit warnings that QR scanning never verifies a merchant or recipient.
- **Email Forensics & Header Analyzer (`EMAIL` channel):**
  - Supports email body, subject, display name, sender address, Reply-To address, raw email headers, pasted full email source (no Gmail login required), and metadata-only attachment inspection.
  - Detects display-name impersonation, free-webmail spoofing, Punycode/lookalike sender domains, Reply-To and Return-Path mismatches, and risky attachment formats/MIME mismatches without opening files or falsely claiming malware.
  - Parses SPF, DKIM, DMARC, `Authentication-Results`, `Received-SPF`, `Received` hops, `Return-Path`, and `Message-ID` (`Pass` / `Fail` / `Neutral` / `None` / `Unknown` / `Not Provided`) with the explicit reminder that passing authentication does not guarantee email legitimacy.
- **Scam Recovery Assistant (`POST /api/incident-response` & `POST /api/follow-up`):**
  - Dedicated emergency-response view (**Scam Recovery Assistant**) where users select what happened across 10 scenarios (phishing link click, password/OTP/banking disclosure, money transfer, unknown app/screen-share, ID documents, extortion, or uncertain).
  - Calibrates incident severity (`Informational`, `Moderate`, `High`, `Critical`), provides prioritized interactive recovery checklists, never requests passwords/OTPs/PINs, and includes India cybercrime reporting guidance (`https://cybercrime.gov.in/` and `1930`).
  - Generates a copyable, secret-redacted incident summary report with evidence to preserve.
- **Scam Tactics Library & Local History:**
  - Educational pattern guide with realistic one-click test scenarios.
  - Browser-local check history (`localStorage`, up to 30 records) with keyword search and verdict filtering.

---

## Tech Stack

- **Frontend:** React 19, TypeScript, Tailwind CSS v4 (`@tailwindcss/vite`), Lucide React, Vite
- **Backend:** Express.js, Node.js, `@google/genai` (server-side Gemini API integration)
- **Testing:** Node.js test runner (`node:test`) via `tsx`

---

## Project Structure

```text
├── server.ts                        # Express server, API routes (/api/analyze, /api/inspect-url, /api/scan-qr, /api/follow-up, /api/incident-response)
├── server/
│   ├── analysisEngine.ts            # Prompt builder, Gemini schema, sender forensics, calibration & validation
│   ├── emailForensics.ts            # RFC header/source parser, SPF/DKIM/DMARC evaluator, attachment metadata checks
│   ├── incidentResponseEngine.ts    # Incident severity calibration, secret redaction, baseline emergency guidance
│   ├── multilingualDetector.ts      # Script + Romanized code-mixed language detection across 5 Indian languages
│   ├── qrScanner.ts                 # Multi-QR image decoder, payment URI & UPI inspector, QR risk classifier
│   └── urlIntelligence.ts           # PSL domain parser, brand impersonation, SSRF/DNS-rebinding guards, threat intel
├── src/
│   ├── App.tsx                      # Root workspace state, localStorage history, view routing
│   ├── main.tsx                     # React entry point
│   ├── index.css                    # Tailwind CSS v4 theme and base dark styling
│   ├── types.ts                     # Shared TypeScript interfaces for analyses, URL intel, and incident recovery
│   ├── utils/
│   │   ├── incidentReport.ts        # Incident scenario definitions & secret-redacted incident report formatter
│   │   └── scamAnalytics.ts         # Local history aggregation, filtering, and privacy-safe CSV export helpers
│   ├── data/
│   │   └── scamReference.ts         # Built-in test scenarios and Scam Tactics Library content
│   └── components/
│       ├── Header.tsx               # Primary navigation header (Analyzer, QR Scanner, Recovery, Intelligence, Tactics, History)
│       ├── SubmissionPanel.tsx      # Multi-channel submission form, screenshot uploader, quick scenarios
│       ├── AssessmentReport.tsx     # Explainable risk report, phrase highlighting, breakdown, and follow-up UI
│       ├── EmailForensicsPanel.tsx  # Sender identity, SPF/DKIM/DMARC cards, headers, and attachment warnings UI
│       ├── WebsiteIntelligencePanel.tsx # Visual domain structure diagram, threat intel, and redirect chain UI
│       ├── QrScannerView.tsx        # QR image upload, preview, payment URI details, and QR findings UI
│       ├── RecoveryAssistant.tsx    # Calm emergency-response intake, interactive checklist, and incident report UI
│       ├── ScamIntelligenceDashboard.tsx # Recharts security analytics dashboard, filters, and CSV export UI
│       ├── TacticsLibrary.tsx       # Educational scam pattern reference cards
│       └── HistoryView.tsx          # Searchable/filterable local check archive
├── tests/
│   ├── analysisEngine.test.ts       # Unit tests for forensics, prompt security, calibration, and 7 scenarios
│   ├── emailForensics.test.ts       # Unit tests for email headers, auth parsing, spoofing, and attachments
│   ├── incidentResponse.test.ts     # Unit tests for 7 incident scenarios, severity calibration, and secret redaction
│   ├── multilingualDetector.test.ts # Unit tests for Hindi/Kannada/Tamil/Telugu, code-mixed formats, and translations
│   ├── qrScanner.test.ts            # Unit tests for QR image validation, multi-QR decoding, URL & UPI scanning
│   ├── scamAnalytics.test.ts        # Unit tests for analytics aggregation, filtering, and privacy-safe CSV export
│   └── urlIntelligence.test.ts      # Unit tests for PSL parsing, impersonation, SSRF protection, and redirects
├── index.html                       # HTML shell and font imports
├── metadata.json                    # App metadata
├── package.json                     # Scripts and dependencies
├── tsconfig.json                    # TypeScript configuration
├── vite.config.ts                   # Vite build and plugin configuration
└── .env.example                     # Environment variable template
```

---

## Installation & Setup

### Prerequisites
- **Node.js** (v20+ recommended; tested on Node.js v24)
- **npm**
- A **Google Gemini API Key**

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment Variables
Create a `.env.local` (or `.env`) file in the project root based on `.env.example`:

```env
GEMINI_API_KEY="your_gemini_api_key_here"
```

> **Security Note:** Never commit `.env` or `.env.local` files or hardcode API keys in frontend source files. All Gemini API calls execute strictly on the Express backend.

### 3. Run in Development
```bash
npm run dev
```
The server listens on `http://localhost:3000` by default (configurable via `PORT`).

### 4. Build & Run in Production
```bash
npm run build
npm start
```

---

## Usage & Verification

1. Open `http://localhost:3000` in your browser.
2. Select a channel (`MSG`, `EMAIL`, `URL`, `OFFER`, or `IMG`), paste suspicious content or upload a screenshot, or click one of the **Quick Test Scenarios**.
3. Click **Analyze Risk** (or press `Ctrl/Cmd + Enter`) to inspect the explainable report, URL forensics, psychological manipulation cards, and recommended next steps.
4. Use the **Need help deciding what to do next?** panel to ask scenario-specific follow-up questions.

### Scripts
- `npm run lint` — Run TypeScript type checking (`tsc --noEmit`)
- `npm test` — Run unit tests (`tsx --test tests/*.test.ts`)
- `npm run build` — Build frontend bundle into `dist/`
- `npm run dev` — Start development Express + Vite server
- `npm run start` — Start production Express server

---

## Security Principles

- Submitted messages, emails, URLs, offers, and screenshots are treated strictly as **untrusted data** wrapped in explicit prompt boundaries so embedded prompt-injection text is never followed.
- URLs are parsed deterministically without ever fetching or opening suspicious external destinations.
- Quotes and risk indicators are grounded against the submitted text to prevent fabricated evidence.
- Absence of detected threats is never presented as an absolute guarantee of safety.
