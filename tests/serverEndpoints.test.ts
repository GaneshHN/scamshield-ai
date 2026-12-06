/**
 * Backend HTTP integration tests for all VerityCheck / ScamShield AI Express endpoints:
 * - GET /api/health & HTTP security headers
 * - POST /api/analyze (validation, multilingual detection, email forensics)
 * - POST /api/inspect-url (PSL domain structure & SSRF protection)
 * - POST /api/scan-qr (controlled QR PNG decoding & validation)
 * - POST /api/follow-up & POST /api/incident-response
 * - Sliding-window rate limiting (HTTP 429)
 */
import test from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import QRCode from "qrcode";
import { createApp, getGeminiApiKey, type AiClientLike } from "../server.ts";

test("Gemini API key resolution supports API_KEY and preserves GEMINI_API_KEY precedence", () => {
  assert.equal(getGeminiApiKey({ API_KEY: "fallback-key" }), "fallback-key");
  assert.equal(getGeminiApiKey({ GEMINI_API_KEY: "primary-key", API_KEY: "fallback-key" }), "primary-key");
  assert.equal(getGeminiApiKey({ GEMINI_API_KEY: " ", API_KEY: " fallback-key " }), "fallback-key");
  assert.equal(getGeminiApiKey({}), undefined);
});

function createMockAiClient(): AiClientLike {
  return {
    models: {
      async generateContent(params: unknown) {
        const p = params as { config?: { responseSchema?: { properties?: Record<string, unknown> } } };
        const props = p.config?.responseSchema?.properties;

        // Incident response schema check
        if (props && "recoveryChecklist" in props) {
          return {
            text: JSON.stringify({
              severity: "Critical",
              severityReason: "Unauthorized payment and OTP exposure.",
              summary: "Contact your bank immediately using the official number.",
              reassuranceNote: "Acting promptly helps limit further exposure.",
              followUpQuestions: ["Did you receive any debit confirmation SMS?"],
              recoveryChecklist: [
                {
                  priority: "Immediate",
                  task: "Call your bank fraud desk",
                  reason: "Freeze cards or UPI access immediately.",
                },
              ],
              evidenceToPreserve: ["Transaction UTR reference"],
            }),
          };
        }

        // Main /api/analyze schema check
        if (props && "redFlags" in props) {
          return {
            text: JSON.stringify({
              verdict: "High Risk",
              riskScore: 88,
              riskScoreExplanation: "Urgent KYC threat with suspicious .xyz link.",
              confidence: "High",
              confidenceReason: "Clear verbatim urgency and lookalike domain.",
              evidenceStrength: "Strong",
              scamCategory: "Bank & Payment Impersonation",
              impersonatedEntity: "SBI",
              summary: "Fake KYC suspension notice requesting OTP.",
              redFlags: [
                {
                  title: "Urgent KYC suspension",
                  category: "Urgency & Pressure",
                  severity: "High",
                  tactic: "Artificial Urgency",
                  excerpt: "turant band ho jayega",
                  translatedExcerpt: "will be closed immediately",
                  explanation: "Creates panic to bypass bank verification.",
                },
              ],
              psychologicalTactics: [
                {
                  technique: "Artificial Urgency",
                  evidence: "turant band ho jayega",
                  explanation: "Forces immediate action.",
                  severity: "High",
                },
              ],
              riskBreakdown: [
                {
                  factor: "URL & Domain Forensics",
                  signal: "Detected",
                  points: 25,
                  rationale: "Uses high-abuse .xyz TLD.",
                },
              ],
              safetySignals: [],
              actionSteps: [
                {
                  priority: "Immediate",
                  action: "Do not click the link or share OTP",
                  detail: "Verify only in the official YONO/SBI app.",
                },
              ],
              verificationChecklist: ["Did you check inside your official bank app?"],
              safeReplyDraft: "",
              translatedSubmission:
                "Your SBI account will be closed immediately due to incomplete KYC.",
            }),
          };
        }

        // Plain text follow-up or QR advisory
        return {
          text: "Do not scan unknown payment QRs or share your OTP; verify directly via the official app.",
        };
      },
    },
  };
}

async function withServer(
  options: { rateLimitMax?: number; aiClient?: AiClientLike; aiTimeoutMs?: number } = {},
  fn: (baseUrl: string) => Promise<void>
) {
  const prevDisable = process.env.DISABLE_LIVE_URL_ENRICHMENT;
  process.env.DISABLE_LIVE_URL_ENRICHMENT = "true";
  const app = await createApp({
    serveFrontend: false,
    rateLimitMax: options.rateLimitMax ?? 50,
    aiClient: options.aiClient ?? createMockAiClient(),
    aiTimeoutMs: options.aiTimeoutMs,
  });
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await fn(baseUrl);
  } finally {
    if (prevDisable === undefined) {
      delete process.env.DISABLE_LIVE_URL_ENRICHMENT;
    } else {
      process.env.DISABLE_LIVE_URL_ENRICHMENT = prevDisable;
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test("GET /api/health returns ok and enforces HTTP security headers without leaking secrets", async () => {
  await withServer({}, async (baseUrl) => {
    const resp = await fetch(`${baseUrl}/api/health`);
    assert.equal(resp.status, 200);
    assert.equal(resp.headers.get("x-content-type-options"), "nosniff");
    assert.equal(resp.headers.get("x-frame-options"), "DENY");
    assert.equal(resp.headers.get("referrer-policy"), "no-referrer");
    assert.equal(resp.headers.get("x-powered-by"), null);

    const data = (await resp.json()) as Record<string, unknown>;
    assert.equal(data.status, "ok");
    assert.equal(data.geminiConfigured, true);

    // Malformed JSON must return clean JSON 400 rather than Express HTML error page
    const malformedResp = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad json",
    });
    assert.equal(malformedResp.status, 400);
    const malformedJson = (await malformedResp.json()) as { error: string };
    assert.match(malformedJson.error, /Invalid JSON/i);
  });
});

test("POST /api/analyze validates bad inputs and returns multilingual + email forensics responses", async () => {
  await withServer({}, async (baseUrl) => {
    // 1. Empty payload -> 400
    const emptyResp = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ channel: "message", content: "   " }),
    });
    assert.equal(emptyResp.status, 400);

    // 2. Unsupported image MIME -> 400
    const badImgResp = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        channel: "screenshot",
        content: "check",
        image: { mimeType: "image/gif", data: "AAAA" },
      }),
    });
    assert.equal(badImgResp.status, 400);

    // 3. Hinglish SMS + Email Forensics -> 200
    const okResp = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        channel: "email",
        senderInfo: "SBI Alert <alert@sbi-kyc.xyz>",
        subject: "KYC Alert",
        content:
          "Aapka SBI khata KYC update na hone ke karan turant band ho jayega: https://sbi-kyc-update.xyz/verify",
        inputLanguage: "auto",
        explanationLanguage: "en",
        emailMeta: {
          rawHeaders:
            "Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail",
          attachments: [{ filename: "kyc_form.pdf.exe", sizeBytes: 12000 }],
        },
      }),
    });
    assert.equal(okResp.status, 200);
    const payload = (await okResp.json()) as {
      analysis: {
        verdict: string;
        languageInfo?: { primaryLanguageCode: string; isMixedLanguage: boolean };
      };
      urlInspections: Array<{ registeredDomain: string }>;
      emailForensics?: {
        authentication: { results: Array<{ status: string }> };
        attachments: Array<{ riskLevel: string }>;
      };
    };

    assert.equal(payload.analysis.verdict, "High Risk");
    assert.equal(payload.analysis.languageInfo?.primaryLanguageCode, "hi");
    assert.equal(payload.analysis.languageInfo?.isMixedLanguage, true);
    assert.ok(
      payload.urlInspections.some(
        (u) => u.registeredDomain === "sbi-kyc-update.xyz"
      )
    );
    assert.equal(payload.emailForensics?.authentication.results[0].status, "Fail");
    assert.equal(payload.emailForensics?.attachments[0].riskLevel, "High");
  });
});

test("POST /api/inspect-url enforces SSRF protection and returns PSL website intelligence", async () => {
  await withServer({}, async (baseUrl) => {
    const ssrfResp = await fetch(`${baseUrl}/api/inspect-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "http://127.0.0.1:8080/admin", live: false }),
    });
    assert.equal(ssrfResp.status, 200);
    const ssrfData = (await ssrfResp.json()) as {
      verdict: string;
      inspection: { ssrfBlocked: boolean };
    };
    assert.equal(ssrfData.verdict, "High Risk");
    assert.equal(ssrfData.inspection.ssrfBlocked, true);

    const pslResp = await fetch(`${baseUrl}/api/inspect-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://login.apple.com.evil.test/signin",
        live: false,
      }),
    });
    assert.equal(pslResp.status, 200);
    const pslData = (await pslResp.json()) as {
      domain: string;
      brandImpersonation: { detected: boolean };
    };
    assert.equal(pslData.domain, "evil.test");
    assert.equal(pslData.brandImpersonation.detected, true);
  });
});

test("POST /api/scan-qr decodes controlled UPI QR PNG and rejects invalid image payloads", async () => {
  await withServer({}, async (baseUrl) => {
    const badResp = await fetch(`${baseUrl}/api/scan-qr`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ image: { mimeType: "image/png", data: "%%%bad%%%" } }),
    });
    assert.equal(badResp.status, 400);

    const qrPng = await QRCode.toBuffer(
      "upi://pay?pa=refund@okaxis&pn=Amazon%20Refund&am=500&cu=INR&tn=Claim%20prize",
      { type: "png", width: 260 }
    );
    const okResp = await fetch(`${baseUrl}/api/scan-qr`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        live: false,
        image: { mimeType: "image/png", data: qrPng.toString("base64") },
      }),
    });
    assert.equal(okResp.status, 200);
    const qrData = (await okResp.json()) as {
      decodingStatus: string;
      codesFound: number;
      aiAdvisory?: string;
    };
    assert.equal(qrData.decodingStatus, "Decoded");
    assert.equal(qrData.codesFound, 1);
    assert.ok(qrData.aiAdvisory);
  });
});

test("POST /api/follow-up and /api/incident-response work and rate limiter enforces HTTP 429", async () => {
  await withServer({ rateLimitMax: 3 }, async (baseUrl) => {
    const followResp = await fetch(`${baseUrl}/api/follow-up`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        question: "What should I do next?",
        originalContent: "Test message",
      }),
    });
    assert.equal(followResp.status, 200);

    const incResp = await fetch(`${baseUrl}/api/incident-response`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        incidentTypes: ["transferred_money"],
        moneyTransferred: "yes",
        description: "Sent money to fake support.",
      }),
    });
    assert.equal(incResp.status, 200);
    const incData = (await incResp.json()) as {
      plan: { severity: string };
    };
    assert.equal(incData.plan.severity, "Critical");

    const thirdResp = await fetch(`${baseUrl}/api/health`);
    assert.equal(thirdResp.status, 200);

    // 4th request within window must trigger HTTP 429
    const limitedResp = await fetch(`${baseUrl}/api/health`);
    assert.equal(limitedResp.status, 429);
    assert.ok(limitedResp.headers.get("retry-after"));
  });
});

test("POST /api/analyze rejects spoofed image bytes (400) and handles AI timeouts gracefully (504)", async () => {
  await withServer(
    {
      aiTimeoutMs: 40,
      aiClient: {
        models: {
          generateContent: async () =>
            new Promise((resolve) => {
              setTimeout(() => resolve({ text: "{}" }), 200);
            }),
        },
      },
    },
    async (baseUrl) => {
      const spoofedImgResp = await fetch(`${baseUrl}/api/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          channel: "screenshot",
          image: {
            mimeType: "image/png",
            data: Buffer.from("<html><script>alert(1)</script></html>").toString("base64"),
          },
        }),
      });
      assert.equal(spoofedImgResp.status, 400);
      const spoofJson = (await spoofedImgResp.json()) as { error: string };
      assert.match(spoofJson.error, /PNG, JPEG, or WebP|verify uploaded image/i);

      const timeoutResp = await fetch(`${baseUrl}/api/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          channel: "message",
          content: "Test timeout handling",
        }),
      });
      assert.equal(timeoutResp.status, 504);
      const timeoutJson = (await timeoutResp.json()) as { error: string };
      assert.match(timeoutJson.error, /timed out/i);

      // Demo Mode QR sample fixture decodes cleanly through /api/scan-qr
      const demoQrResp = await fetch(`${baseUrl}/api/demo/qr-sample`);
      assert.equal(demoQrResp.status, 200);
      const demoQr = (await demoQrResp.json()) as {
        mimeType: string;
        data: string;
        isDemonstrationData: boolean;
      };
      assert.equal(demoQr.isDemonstrationData, true);

      const demoScanResp = await fetch(`${baseUrl}/api/scan-qr`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          live: false,
          image: { mimeType: demoQr.mimeType, data: demoQr.data },
        }),
      });
      assert.equal(demoScanResp.status, 200);
      const demoScanJson = (await demoScanResp.json()) as {
        decodingStatus: string;
        overallVerdict: string;
      };
      assert.equal(demoScanJson.decodingStatus, "Decoded");
      assert.equal(demoScanJson.overallVerdict, "High Risk");
    }
  );
});
