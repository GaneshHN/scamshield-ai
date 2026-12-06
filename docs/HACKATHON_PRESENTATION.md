# VerityCheck (ScamShield AI) — Hackathon Presentation & Demo Package

## 1. Product Description
**VerityCheck (ScamShield AI)** is a full-stack digital trust, scam forensics, and incident-response web application built with React 19, TypeScript, Tailwind CSS v4, Express.js, and Google Gemini (`@google/genai`). Instead of acting as an opaque binary labeler, VerityCheck inspects messages, emails, URLs, offers, screenshots, and QR code images without opening dangerous destinations, explains *exactly* which words or domain structures triggered suspicion, separates threat risk from certainty, and guides users step-by-step if they have already interacted with a scammer.

## 2. Problem Statement
Everyday internet users are targeted across SMS, email, messaging apps, QR stickers, and job/payment platforms using psychological pressure, subdomain spoofing, regional code-mixed languages (e.g., Hinglish, Kannada-English), and disguised UPI payment requests. Existing generic spam filters or opaque "safe/unsafe" banners rarely explain *why* something is risky—leaving users unsure how to verify an alert independently or what safe containment actions to take if they already clicked a link or shared an OTP.

## 3. Proposed Solution
VerityCheck combines **deterministic technical forensics** with **prompt-injection-isolated Gemini AI reasoning** inside a clean, accessible security workspace:
- Multi-channel inspection (`MSG`, `EMAIL`, `URL`, `OFFER`, `IMG`, plus standalone `QR Scanner`).
- Public Suffix List (`tldts`) URL anatomy & SSRF-hardened redirect/reputation checks that never execute untrusted links in a browser.
- Evidence-grounded explainability (verbatim highlighted phrases, 8 psychological manipulation tactics, separated `riskScore` vs. `confidence`).
- Multilingual & code-mixed Indian language support (English, Hindi, Kannada, Tamil, Telugu).
- Non-blaming **Scam Recovery Assistant** for post-incident harm reduction.

## 4. Target Users
- Everyday smartphone and banking users verifying unexpected SMS alerts, delivery notices, or QR codes.
- Job seekers and retail investors checking recruitment or high-yield offers before paying fees or sharing IDs.
- Regional and multilingual speakers receiving code-mixed scams in Hinglish, Kannada-English, Tamil-English, or Telugu-English.
- Community digital-safety helpers and IT/fraud support desks seeking transparent explanations for non-technical users.

## 5. Key Differentiators
1. **Explainable Evidence Grounding:** Server-side checks verify that cited text excerpts exist verbatim inside user submissions so fabricated quotes do not reach the UI.
2. **Never Opens Untrusted Links in the Client:** URL forensics and optional IP-pinned `HEAD` checks enforce strict SSRF and DNS-rebinding defenses without running remote JavaScript.
3. **Honest Uncertainty Separation:** Separates `riskScore` (`0–100`), `confidence` (`Low`/`Medium`/`High`), and threat-intel lookup state (`Not Verified` / `Unknown` rather than claiming `"Safe"` without evidence).
4. **QR + UPI Payment Awareness:** Decodes multi-QR images offline (`sharp` + `jsQR`) and explicitly warns that scanning a payment QR sends money *out*, not in.
5. **Reproducible Benchmark Harness:** Ships with an executable evaluation pipeline (`npm run eval`) reporting confusion matrix, precision/recall/F1, and explicit weaknesses.

## 6. Technical Architecture
- **Frontend (`src/`):** React 19 + TypeScript (strict) + Tailwind CSS v4 (`Vite`), with lazy-loaded workspace views (`DemoModeView`, `QrScannerView`, `RecoveryAssistant`, `ScamIntelligenceDashboard`, `EvaluationPanel`, `TacticsLibrary`, `HistoryView`). History is persisted only locally in `localStorage` (screenshots excluded).
- **Backend (`server.ts` & `server/`):** Express.js server holding `GEMINI_API_KEY` and optional Safe Browsing/Web Risk credentials strictly server-side, enforcing sliding-window rate limits, input/image magic-byte validation (`sharp`), security headers (`nosniff`, `DENY`, `no-referrer`, production CSP), and `25s` AI timeouts.

## 7. AI & Forensics Workflow
1. User submits text/URL/headers/screenshot (or QR image).
2. Backend runs deterministic extractors first: `analyzeEmailForensics`, `extractUrls` (PSL via `tldts` + optional SSRF-guarded enrichment), `inspectSenderInfo`, and `detectSubmissionLanguage`.
3. Untrusted user text is wrapped inside `<untrusted_submission>` delimiters and paired with deterministic pre-checks and the 7-factor scoring rubric in `buildAnalysisPrompt`.
4. Gemini returns schema-constrained JSON (`@google/genai`), which passes through `validateAndCalibrateAnalysis` (excerpt grounding, insufficient-evidence `"Safe"` suppression, score/verdict calibration, clearing `safeReplyDraft` on `High Risk`).

## 8. Security & Privacy Summary
- All API secrets stay on the backend (`server.ts`); no secrets are bundled in client code.
- File uploads check MIME type, Base64 bounds (`<= 5 MB`), pixel limits, and `sharp` binary image format on both `/api/analyze` and `/api/scan-qr`.
- Accidental OTPs, PINs, and card numbers are redacted by `redactSensitiveSecrets` before follow-up prompts or copyable incident reports.
- See [`docs/SECURITY_THREAT_MODEL.md`](SECURITY_THREAT_MODEL.md) for the complete threat model.

## 9. Observed Evaluation Results (Executed Locally)
- **Automated Test Suite (`npm test`):** `63/63` unit and Express HTTP integration tests pass (`tsx --test tests/*.test.ts`).
- **Curated Synthetic Benchmark (`npm run eval` — `evaluation/latest-report.json`):**
  - *Scope note:* Internal 20-case synthetic benchmark (`1.0.0-synthetic-sample`), **not** a real-world population prevalence study.
  - *Offline Deterministic Baseline Mode Results:* `80.0%` binary accuracy (`TP=10, FP=0, TN=6, FN=4`), `100.0%` precision, `71.4%` recall, `83.3%` F1 score, `0.0%` false-positive rate, `28.6%` false-negative rate, `100.0%` evidence consistency, `~2.0 ms` average latency.
  - *Observed Finding:* The 4 missed threats in offline deterministic mode (`BENCH-08`, `BENCH-09`, `BENCH-10`, `BENCH-20`) are pure social-engineering texts or link-shortener cases that rely on live Gemini semantic inference (when `GEMINI_API_KEY` is configured via `npm run eval -- --live`).

## 10. Known Limitations
- Semantic analysis of links-free social-engineering lures requires a live `GEMINI_API_KEY` and Gemini API connectivity.
- Live reputation verification (`Google Safe Browsing` / `Web Risk`) requires optional API keys; when absent, lookups report `"Not Verified"`.
- In-memory rate limiting resets on server restart and does not share state across multiple horizontally scaled instances.
- Browser `localStorage` stores recent non-image check summaries unencrypted on the local device until cleared.

## 11. Future Roadmap
1. Add live benchmark execution tracking across model versions in CI when API quota is allocated.
2. Add lightweight deterministic lexical fallbacks for gift-card and advance-fee phrases to strengthen offline resilience.
3. Expand regional language coverage (Marathi, Bengali, Malayalam, Gujarati) with native-speaker adversarial review.
4. Support shared Redis-backed rate limiting and optional ephemeral session mode for public kiosks.

---

## 3-Minute Live Demo Script

- **0:00–0:30 — Explain the Problem:**
  "Scammers don't just use malicious links anymore—they exploit urgency, fake job offers, code-mixed Hindi or Kannada texts, and disguised UPI payment QR codes. Most tools either give a blunt 'suspicious' label with no explanation or leave users panicked after clicking."
- **0:30–1:00 — Introduce VerityCheck:**
  "We built **VerityCheck**, an explainable security and incident-recovery workbench. Notice three design principles right away: untrusted links are never opened in your browser, AI confidence is tracked separately from threat severity, and we ship an interactive **Demo Mode** plus an automated **Evaluation Benchmark**."
- **1:00–2:15 — Demonstrate Realistic Scenarios (via Demo Mode & Tools):**
  1. *Lookalike Payment URL (`Demo Scenario #3` -> Open in Analyzer / Website Intelligence):* Point out the visual domain anatomy separating the left-hand `appleid` subdomain from the real PSL owner `example.test`, plus SSRF protection and honest `"Not Verified"` threat intel status.
  2. *Multilingual Code-Mixed SMS (`Demo Scenario #7` — Hinglish KYC Scam):* Show automatic detection of code-mixed Hindi-English, verbatim highlighted phrase excerpts (`Red Flags` & `Flagged Phrases in Context`), and 7-factor score calibration.
  3. *UPI Payment QR Scam (`Demo Scenario #8` -> Open in QR Scanner):* Show server-side QR decoding of the synthetic PNG, parsed payee/VPA/amount fields, and explicit warning that payment QRs send money *out* of your account.
- **2:15–2:40 — Show Evidence-Based Guidance & Incident Recovery:**
  Click **Open Scam Recovery Assistant**, select *I shared an OTP* or *I transferred money*, and show the prioritized non-blaming checklist, India cybercrime helpline `1930` / `https://cybercrime.gov.in/`, and the copyable **Secret-Free Incident Summary Report**.
- **2:40–3:00 — Impact & Future Potential:**
  Switch briefly to **Scam Intelligence → Benchmark Evaluation** to show our live metrics (`80.0%` offline baseline precision `100%` with explicit social-engineering gap documented) and wrap up with regional language expansion and offline fallback hardening.

---

## Slide Outline (8 Slides)

1. **Title:** VerityCheck (ScamShield AI) — Explainable Scam Forensics & Calm Incident Recovery.
2. **Problem:** Why opaque verdicts fail against multilingual social engineering, subdomain spoofing, and payment QR fraud.
3. **Solution:** Deterministic URL/Email/QR forensics + prompt-isolated Gemini explainability + non-blaming Recovery Assistant.
4. **Product Demonstration:** Screenshots / live walkthrough of Split-Pane Analyzer, Visual PSL Domain Anatomy, QR Scanner, and Demo Mode.
5. **Technical Architecture:** React 19/Vite client, Express security boundary, SSRF-pinned inspection, sharp/jsQR decoding, calibration guardrails.
6. **Evaluation:** Executed `63/63` automated tests + 20-case synthetic benchmark confusion matrix (`TP/FP/TN/FN`), evidence-grounding audit, and honest limitations.
7. **Impact:** Accessible protection for everyday banking, recruitment, and multilingual Indian-language users—empowering verification before panic.
8. **Future Roadmap:** Offline lexical fallback rules, additional Indian languages, CI live benchmark regression tracking, multi-instance Redis rate limits.

---

## Pre-Demo Checklist
- [ ] Run `npm run lint && npm test && npm run build` cleanly on the demo laptop.
- [ ] Verify `.env` or environment secrets contain `GEMINI_API_KEY` (never open `.env` on projector!).
- [ ] Confirm `GET /api/health` returns `geminiConfigured: true`.
- [ ] Clear personal browser `localStorage` if desired, or seed 2–3 Demo Mode runs beforehand so **Scam Intelligence** charts look crisp.
- [ ] Keep screen zoom comfortable (`100%`–`110%`) for legibility.

## Backup Demo Plan (If Gemini API or Internet Fails During Judging)
1. **QR Code Scanner (#8 Demo Scenario):** Runs **100% offline/locally** (`GET /api/demo/qr-sample` -> `POST /api/scan-qr` using `sharp` + `jsQR` + passive UPI/PSL URL inspection).
2. **URL Intelligence Panel (`POST /api/inspect-url`):** Demonstrate PSL domain anatomy, Punycode/IDN homograph decoding, brand impersonation, and SSRF protection offline (`live: false`).
3. **Scam Intelligence → Benchmark Evaluation:** Showcase interactive confusion matrix, F1 score, and case-by-case results pre-generated from `npm run eval` (`evaluation/latest-report.json`).
4. **Automated Test Suite (`npm test`):** Run `npm test` in terminal (`63/63` passing in ~2 seconds) to prove end-to-end backend, HTTP endpoint, SSRF, email forensics, multilingual, and QR decoding correctness live without external internet.
