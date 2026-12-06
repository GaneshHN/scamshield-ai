# VerityCheck Security Architecture & Threat Model

## 1. Security Boundaries
- **Browser Client (`src/`):** Handles user interaction, client-side upload bounds (`PNG`, `JPEG`, `WebP` <= 5 MB), text limit (<= 15,000 chars), and ephemeral `localStorage` persistence of the 30 most recent assessment summaries (excluding binary screenshot blobs). Never stores API credentials or contacts external scanned URLs.
- **Express Backend (`server.ts` & `server/`):** Holds `GEMINI_API_KEY`, optional Safe Browsing/Web Risk keys, validates every request payload, decodes QR/screenshot bytes safely in-memory via `sharp`, enforces SSRF-hardened URL inspection, wraps all AI calls cleanly with timeouts, and rate-limits `/api/*` endpoints.

## 2. Mitigated Threats
| Threat | Mitigation in VerityCheck | Verified Location |
| --- | --- | --- |
| **Prompt Injection via Untrusted Text/Images** | Submitted text, subjects, and senders are delimited in `<untrusted_submission>` tags and explicit system instructions treat all user text strictly as untrusted data. Verbatim excerpts are grounded server-side against the user's input. | `server/analysisEngine.ts` |
| **SSRF & DNS Rebinding** | Non-HTTP(S) schemes (`file://`, `javascript:`, `data:`) rejected. Internal hostnames (including trailing-dot variants such as `localhost.`), private/link-local/reserved IPv4 & IPv6/IPv4-mapped ranges blocked. DNS resolved before connection, TCP/TLS sockets pinned to validated public IPs, and every redirect hop re-validated. | `server/urlIntelligence.ts` |
| **Secret Exposure in Client Bundle** | No `VITE_` secret environment variables exist. `/api/health` returns boolean availability flags only. Logs record route names and error types without request bodies or keys. | `server.ts` |
| **Malformed / Spoofed File Uploads** | Client and server enforce `PNG`/`JPEG`/`WebP` MIME, <= 5 MB byte limits, Base64 syntax, and binary magic-byte + pixel dimension verification via `sharp` (`limitInputPixels: 25_000_000`) on both `/api/analyze` and `/api/scan-qr`. | `server.ts`, `server/qrScanner.ts` |
| **XSS & Formula Injection** | React auto-escapes rendered strings (`dangerouslySetInnerHTML` is unused). Submitted URLs are inspected passively and never rendered as executable/clickable links. CSV exports neutralize `=`, `+`, `-`, `@` formula prefixes. | `src/components/*.tsx`, `src/utils/scamAnalytics.ts` |
| **Accidental Credential Logging / Forwarding** | `redactSensitiveSecrets` strips card-number patterns, OTPs, and PINs in Incident Response and Follow-Up payloads before prompt construction and copyable incident summaries. Recovery Assistant never asks for passwords or OTPs. | `server/incidentResponseEngine.ts`, `server.ts`, `src/utils/incidentReport.ts` |
| **DoS / Quota Drain** | Sliding-window rate limiter on `/api/*` (`60` req/min default) and stricter limiter on AI/image endpoints (`25` req/min default), JSON body cap (`10mb`), pruned IP buckets (`>2000` keys), and AI timeout handling (`504`). | `server.ts` |

## 3. Known Remaining Risks & Production Recommendations
1. **Single-Process In-Memory Rate Limiter:** Per-IP sliding windows live in Node process memory; deploy behind a shared reverse-proxy WAF or Redis-backed rate limiter for multi-instance horizontal scaling.
2. **Client-Side `localStorage` Confidentiality:** Local check history is readable by scripts running in the same browser origin or local device users; users on shared computers should click **Clear History** in `Recent Checks`.
3. **DNS/TLS Inspection Limitations:** Optional live URL enrichment inspects public DNS, RDAP, and TLS metadata without executing scripts; it cannot detect zero-day phishing pages hosted on compromised legitimate domains without optional reputation keys (`GOOGLE_SAFE_BROWSING_API_KEY` / `GOOGLE_WEB_RISK_API_KEY`).
4. **LLM Availability & Variability:** Semantic classification relies on Gemini availability and valid billing/quota. Always surface VerityCheck as an advisory decision-support aid rather than a guaranteed security oracle.
