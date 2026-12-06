/**
 * QR Code Security Scanner & Payment URI Inspector for ScamShield AI (VerityCheck).
 *
 * Security & accuracy principles:
 * - Validates image MIME type (PNG, JPEG, WebP), byte size (<= 5 MB), and dimensions.
 * - Decodes one or multiple QR codes per image safely in memory via sharp + jsQR.
 * - Never executes embedded instructions, never opens destination URLs in a browser,
 *   and never initiates payments.
 * - Routes embedded URLs through `urlIntelligence.ts` (PSL domain parsing, brand
 *   impersonation, SSRF/DNS-rebinding protection, and optional threat intel).
 * - Explicitly warns that valid UPI/payment syntax or QR decoding does NOT prove
 *   that a merchant or payment recipient is genuine.
 */

import jsQR from "jsqr";
import sharp from "sharp";
import type {
  QrCodeFinding,
  QrDestinationType,
  QrIndicator,
  QrPaymentDetails,
  QrScanResult,
  RiskVerdict,
} from "../src/types.ts";
import {
  enrichUrlWithThreatIntelligence,
  inspectSingleUrl,
} from "./urlIntelligence.ts";

export const ALLOWED_QR_MIME_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
]);

export const MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024;
export const MIN_QR_DIMENSION = 16;
export const MAX_QR_DIMENSION = 8000;
export const MAX_QR_PIXELS = 25_000_000;

export const MERCHANT_VERIFICATION_WARNING =
  "QR code scanning inspects encoded data only—it never proves that a merchant, website, or payment recipient is genuine.";

export const PAYMENT_VERIFICATION_WARNING =
  "Valid UPI or payment URI syntax does NOT verify that the merchant or recipient is genuine. Always confirm the recipient name directly with the merchant before paying.";

const PAYMENT_SCHEMES = new Set([
  "upi",
  "bitcoin",
  "ethereum",
  "litecoin",
  "solana",
  "dogecoin",
  "paytmmp",
  "phonepe",
  "tez",
  "gpay",
]);

const SUSPICIOUS_PAYMENT_LURES = [
  "prize",
  "lottery",
  "reward",
  "cashback",
  "refund",
  "kyc",
  "verify",
  "verification",
  "claim",
  "processing fee",
  "clearance",
  "receive money",
  "unlock",
  "suspended",
  "urgent",
];

const BRAND_PAYMENT_TERMS = [
  "amazon",
  "flipkart",
  "google",
  "apple",
  "paypal",
  "rbi",
  "income tax",
  "irs",
  "sbi",
  "hdfc",
  "icici",
  "axis",
  "bank",
  "police",
  "customs",
];

const PERSONAL_UPI_HANDLES = new Set([
  "okaxis",
  "okicici",
  "okhdfcbank",
  "oksbi",
  "ybl",
  "ibl",
  "axl",
  "paytm",
  "upi",
  "apl",
]);

function deriveVerdict(score: number): RiskVerdict {
  if (score >= 70) return "High Risk";
  if (score >= 40) return "Suspicious";
  if (score >= 20) return "Low Risk";
  return "Safe";
}

function maskBoundingRegion(
  rgba: Uint8ClampedArray,
  width: number,
  height: number,
  location: NonNullable<ReturnType<typeof jsQR>>["location"]
) {
  const xs = [
    location.topLeftCorner.x,
    location.topRightCorner.x,
    location.bottomLeftCorner.x,
    location.bottomRightCorner.x,
  ];
  const ys = [
    location.topLeftCorner.y,
    location.topRightCorner.y,
    location.bottomLeftCorner.y,
    location.bottomRightCorner.y,
  ];

  const pad = 8;
  const minX = Math.max(0, Math.floor(Math.min(...xs)) - pad);
  const maxX = Math.min(width - 1, Math.ceil(Math.max(...xs)) + pad);
  const minY = Math.max(0, Math.floor(Math.min(...ys)) - pad);
  const maxY = Math.min(height - 1, Math.ceil(Math.max(...ys)) + pad);

  for (let y = minY; y <= maxY; y++) {
    for (let x = minX; x <= maxX; x++) {
      const idx = (y * width + x) * 4;
      rgba[idx] = 255;
      rgba[idx + 1] = 255;
      rgba[idx + 2] = 255;
      rgba[idx + 3] = 255;
    }
  }
}

function scanSubRegion(
  rgba: Uint8ClampedArray,
  fullWidth: number,
  x0: number,
  y0: number,
  subW: number,
  subH: number
): string | null {
  if (subW < 24 || subH < 24) return null;
  const sub = new Uint8ClampedArray(subW * subH * 4);
  for (let y = 0; y < subH; y++) {
    const srcStart = ((y0 + y) * fullWidth + x0) * 4;
    const dstStart = y * subW * 4;
    sub.set(rgba.subarray(srcStart, srcStart + subW * 4), dstStart);
  }
  const found = jsQR(sub, subW, subH, { inversionAttempts: "attemptBoth" });
  return found?.data?.trim() || null;
}

/**
 * Extracts one or multiple unique QR payloads from an RGBA image buffer by
 * masking detected regions iteratively and probing halves/quadrants when needed.
 */
export function extractMultipleQrCodes(
  rgbaInput: Uint8ClampedArray,
  width: number,
  height: number
): string[] {
  const payloads: string[] = [];
  const seen = new Set<string>();
  const working = new Uint8ClampedArray(rgbaInput);

  for (let attempt = 0; attempt < 6; attempt++) {
    const code = jsQR(working, width, height, {
      inversionAttempts: "attemptBoth",
    });
    if (!code) break;
    const text = code.data.trim();
    if (text && !seen.has(text)) {
      seen.add(text);
      payloads.push(text);
    }
    maskBoundingRegion(working, width, height, code.location);
  }

  // Fallback split-region scan in case two QR codes are tightly spaced
  if (payloads.length <= 1 && width >= 120 && height >= 120) {
    const halfW = Math.floor(width / 2);
    const halfH = Math.floor(height / 2);
    const regions: Array<[number, number, number, number]> = [
      [0, 0, halfW, height],
      [halfW, 0, width - halfW, height],
      [0, 0, width, halfH],
      [0, halfH, width, height - halfH],
      [0, 0, halfW, halfH],
      [halfW, 0, width - halfW, halfH],
      [0, halfH, halfW, height - halfH],
      [halfW, halfH, width - halfW, height - halfH],
    ];
    for (const [x, y, w, h] of regions) {
      const text = scanSubRegion(rgbaInput, width, x, y, w, h);
      if (text && !seen.has(text)) {
        seen.add(text);
        payloads.push(text);
      }
      if (payloads.length >= 6) break;
    }
  }

  return payloads;
}

function getParamCaseInsensitive(
  params: URLSearchParams,
  key: string
): string | undefined {
  const direct = params.get(key);
  if (direct !== null) return direct.trim() || undefined;
  const target = key.toLowerCase();
  for (const [k, v] of params.entries()) {
    if (k.toLowerCase() === target) {
      return v.trim() || undefined;
    }
  }
  return undefined;
}

function inspectPaymentUri(payload: string): QrPaymentDetails {
  const indicators: QrIndicator[] = [];
  let scheme = "payment";

  const schemeMatch = payload.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (schemeMatch) {
    scheme = schemeMatch[1].toLowerCase();
  }

  let parsed: URL | null = null;
  try {
    parsed = new URL(payload);
  } catch {
    parsed = null;
  }

  if (scheme === "upi" && parsed) {
    const pa = getParamCaseInsensitive(parsed.searchParams, "pa");
    const pn = getParamCaseInsensitive(parsed.searchParams, "pn");
    const am = getParamCaseInsensitive(parsed.searchParams, "am");
    const cu = getParamCaseInsensitive(parsed.searchParams, "cu") || "INR";
    const tn = getParamCaseInsensitive(parsed.searchParams, "tn");
    const mc = getParamCaseInsensitive(parsed.searchParams, "mc");
    const refUrl = getParamCaseInsensitive(parsed.searchParams, "url");

    if (!pa) {
      indicators.push({
        label: "Missing UPI payment address (pa)",
        severity: "High",
        detail:
          "The UPI link does not specify a payee VPA address, making the recipient unclear.",
      });
    }
    if (!pn) {
      indicators.push({
        label: "Missing payee display name (pn)",
        severity: "Medium",
        detail:
          "No payee name is included in the QR code; confirm the recipient manually in your payment app before approving.",
      });
    }

    if (am) {
      const numericAmount = Number(am);
      if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
        indicators.push({
          label: "Invalid or unusual payment amount",
          severity: "Medium",
          detail: `Encoded amount '${am}' is malformed or non-positive.`,
        });
      } else {
        indicators.push({
          label: `Pre-filled payment request (${cu} ${am})`,
          severity: numericAmount >= 5000 ? "Medium" : "Low",
          detail:
            "Scanning a payment QR sends money OUT of your account—you never need to enter a UPI PIN or approve a payment QR to receive money.",
        });
      }
    }

    const noteAndName = `${pn ?? ""} ${tn ?? ""}`.toLowerCase();
    const matchedLures = SUSPICIOUS_PAYMENT_LURES.filter((kw) =>
      noteAndName.includes(kw)
    );
    if (matchedLures.length > 0) {
      indicators.push({
        label: "Suspicious prize, refund, or KYC lure in payment details",
        severity: "High",
        detail: `Payment description/name uses scam-lure wording (${matchedLures.join(", ")}). Scammers often disguise outgoing payment QRs as 'refunds' or 'prize claims'.`,
      });
    }

    if (pa && pn) {
      const handle = pa.split("@")[1]?.toLowerCase() ?? "";
      const claimsOfficialBrand = BRAND_PAYMENT_TERMS.some((term) =>
        pn.toLowerCase().includes(term)
      );
      if (claimsOfficialBrand && PERSONAL_UPI_HANDLES.has(handle) && !mc) {
        indicators.push({
          label: "Official-sounding payee using consumer UPI handle",
          severity: "High",
          detail: `Payee name '${pn}' references a major brand/institution while using a standard consumer handle (@${handle}) without a merchant category code.`,
        });
      }
    }

    if (refUrl) {
      const urlCheck = inspectSingleUrl(refUrl);
      if (urlCheck && (urlCheck.indicators?.length ?? 0) > 0) {
        indicators.push({
          label: "Suspicious external reference URL inside UPI QR",
          severity: "High",
          detail: `Embedded 'url' parameter (${refUrl}) has suspicious domain flags.`,
        });
      }
    }

    return {
      scheme: "UPI",
      payeeName: pn,
      paymentAddress: pa,
      merchantCode: mc,
      amount: am,
      currency: cu,
      description: tn,
      verificationWarning: PAYMENT_VERIFICATION_WARNING,
      suspiciousIndicators: indicators,
    };
  }

  // Cryptocurrency or generic payment URIs (bitcoin:, ethereum:, etc.)
  const rawTarget = payload.replace(/^[a-zA-Z0-9+.-]+:\/?\/?/, "").split("?")[0];
  const amount = parsed?.searchParams.get("amount") || undefined;
  const label = parsed?.searchParams.get("label") || undefined;
  const message = parsed?.searchParams.get("message") || undefined;

  indicators.push({
    label: `Irreversible ${scheme.toUpperCase()} payment URI`,
    severity: "Medium",
    detail:
      "Cryptocurrency and instant payment transfers cannot be reversed once authorized. Verify the recipient address independently.",
  });

  return {
    scheme: scheme.toUpperCase(),
    payeeName: label,
    paymentAddress: rawTarget || undefined,
    amount,
    currency: scheme.toUpperCase(),
    description: message,
    verificationWarning: PAYMENT_VERIFICATION_WARNING,
    suspiciousIndicators: indicators,
  };
}

function classifyQrPayload(payload: string): QrDestinationType {
  const trimmed = payload.trim();
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  const scheme = schemeMatch?.[1]?.toLowerCase();

  if (scheme && PAYMENT_SCHEMES.has(scheme)) {
    return "payment_uri";
  }
  if (scheme === "http" || scheme === "https") {
    return "url";
  }
  if (/^www\./i.test(trimmed)) {
    return "url";
  }
  if (/^BEGIN:VCARD/i.test(trimmed) || /^MECARD:/i.test(trimmed)) {
    return "contact";
  }
  if (/^WIFI:/i.test(trimmed)) {
    return "wifi";
  }
  if (
    !scheme &&
    !trimmed.includes(" ") &&
    /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:\/.*)?$/.test(trimmed)
  ) {
    return "url";
  }
  if (scheme) {
    return "other";
  }
  return "plain_text";
}

export interface QrScanOptions {
  enableLiveUrlIntel?: boolean;
}

/**
 * Classifies and analyzes a single decoded QR payload without executing
 * commands, opening links, or initiating payments.
 */
export async function analyzeQrPayload(
  payload: string,
  index: number,
  options: QrScanOptions = {}
): Promise<QrCodeFinding> {
  const destinationType = classifyQrPayload(payload);

  if (destinationType === "url") {
    const passive = inspectSingleUrl(payload);
    if (passive) {
      const inspected = options.enableLiveUrlIntel
        ? await enrichUrlWithThreatIntelligence(passive, { timeoutMs: 2500 })
        : passive;

      const indicators: QrIndicator[] = (inspected.indicators ?? []).map((i) => ({
        label: i.label,
        severity: i.severity,
        detail: i.detail,
      }));
      const riskScore = inspected.riskScore ?? 0;
      const verdict = inspected.verdict ?? deriveVerdict(riskScore);

      return {
        index,
        rawPayload: payload,
        destinationType: "url",
        riskScore,
        verdict,
        urlInspection: inspected,
        indicators,
        recommendations: inspected.recommendations ?? [
          "Review the true registered domain above before deciding whether to open this link.",
        ],
      };
    }
  }

  if (destinationType === "payment_uri") {
    const paymentDetails = inspectPaymentUri(payload);
    const indicators = paymentDetails.suspiciousIndicators;
    let riskScore = 20; // Baseline caution for any QR payment request
    for (const ind of indicators) {
      riskScore += ind.severity === "High" ? 30 : ind.severity === "Medium" ? 15 : 5;
    }
    riskScore = Math.min(100, riskScore);
    const verdict = deriveVerdict(riskScore);

    return {
      index,
      rawPayload: payload,
      destinationType: "payment_uri",
      riskScore,
      verdict,
      paymentDetails,
      indicators,
      recommendations: [
        "Verify the recipient name and amount inside your payment app before entering your PIN.",
        "Remember: you NEVER need to scan a QR code or enter a UPI PIN to receive a refund or prize.",
      ],
    };
  }

  if (destinationType === "contact") {
    const fnMatch = payload.match(/(?:FN|N):([^\r\n;]+)/i);
    const telMatch = payload.match(/TEL[^:]*:([^\r\n;]+)/i);
    const urlMatch = payload.match(/URL:([^\r\n;]+)/i);
    const indicators: QrIndicator[] = [];
    let urlInspection = undefined;
    let riskScore = 5;

    if (urlMatch?.[1]) {
      const parsedUrl = inspectSingleUrl(urlMatch[1].trim());
      if (parsedUrl) {
        urlInspection = parsedUrl;
        riskScore = parsedUrl.riskScore ?? 5;
        for (const ind of parsedUrl.indicators ?? []) {
          indicators.push({
            label: `Contact URL: ${ind.label}`,
            severity: ind.severity,
            detail: ind.detail,
          });
        }
      }
    }

    const summary = [
      fnMatch?.[1] ? `Name: ${fnMatch[1].trim()}` : null,
      telMatch?.[1] ? `Phone: ${telMatch[1].trim()}` : null,
      urlMatch?.[1] ? `URL: ${urlMatch[1].trim()}` : null,
    ]
      .filter(Boolean)
      .join(" · ");

    return {
      index,
      rawPayload: payload,
      destinationType: "contact",
      riskScore,
      verdict: deriveVerdict(riskScore),
      urlInspection,
      contactSummary: summary || "Contact card payload",
      indicators,
      recommendations: [
        "Confirm the contact details belong to the expected person or business before saving.",
      ],
    };
  }

  if (destinationType === "other") {
    const passiveNonWeb = inspectSingleUrl(payload);
    const indicators: QrIndicator[] = passiveNonWeb?.indicators?.map((i) => ({
      label: i.label,
      severity: i.severity,
      detail: i.detail,
    })) ?? [
      {
        label: "Non-standard URI action scheme",
        severity: "Medium",
        detail:
          "Encodes a non-HTTP action URI (such as sms:, tel:, or executable scheme); inspect carefully before triggering any app.",
      },
    ];
    const riskScore = passiveNonWeb?.riskScore ?? 45;
    return {
      index,
      rawPayload: payload,
      destinationType: "other",
      riskScore,
      verdict: deriveVerdict(riskScore),
      urlInspection: passiveNonWeb ?? undefined,
      indicators,
      recommendations: [
        "Do not allow your phone to automatically dial, send an SMS, or run an unfamiliar URI from a QR code.",
      ],
    };
  }

  if (destinationType === "wifi") {
    const ssidMatch = payload.match(/S:([^;]+)/);
    return {
      index,
      rawPayload: payload,
      destinationType: "wifi",
      riskScore: 20,
      verdict: "Low Risk",
      indicators: [
        {
          label: "Wi-Fi auto-join configuration",
          severity: "Low",
          detail: `Connects your device to network '${ssidMatch?.[1] ?? "unknown"}'. Public QR Wi-Fi networks should be treated as untrusted.`,
        },
      ],
      recommendations: [
        "Only join public Wi-Fi networks from trusted venues and avoid banking over unknown Wi-Fi.",
      ],
    };
  }

  // Plain text
  const lower = payload.toLowerCase();
  const textLures = [
    "otp",
    "urgent",
    "suspended",
    "verify",
    "prize",
    "lottery",
    "gift card",
    "wire transfer",
  ].filter((kw) => lower.includes(kw));

  const indicators: QrIndicator[] =
    textLures.length > 0
      ? [
          {
            label: "Suspicious lure keywords in plain-text QR",
            severity: "Medium",
            detail: `Contains wording commonly used in scams (${textLures.join(", ")}).`,
          },
        ]
      : [];
  const riskScore = textLures.length > 0 ? 45 : 0;

  return {
    index,
    rawPayload: payload,
    destinationType: "plain_text",
    riskScore,
    verdict: deriveVerdict(riskScore),
    indicators,
    recommendations:
      textLures.length > 0
        ? ["Verify any urgent claim or request directly through official channels."]
        : ["Plain text only—no clickable link or payment URI was encoded."],
  };
}

/**
 * Validates, decodes, and security-analyzes all QR codes found in a Base64
 * PNG, JPEG, or WebP image buffer.
 */
export async function scanQrCodeImage(
  mimeType: string,
  base64Data: string,
  options: QrScanOptions = {}
): Promise<QrScanResult> {
  if (!ALLOWED_QR_MIME_TYPES.has(mimeType)) {
    return {
      decodingStatus: "Invalid Image",
      imageMetadata: { mimeType, width: 0, height: 0, sizeBytes: 0 },
      codesFound: 0,
      findings: [],
      overallRiskScore: 0,
      overallVerdict: "Safe",
      merchantWarning: MERCHANT_VERIFICATION_WARNING,
    };
  }

  const buffer = Buffer.from(base64Data, "base64");
  if (buffer.length === 0 || buffer.length > MAX_QR_IMAGE_BYTES) {
    return {
      decodingStatus: "Invalid Image",
      imageMetadata: { mimeType, width: 0, height: 0, sizeBytes: buffer.length },
      codesFound: 0,
      findings: [],
      overallRiskScore: 0,
      overallVerdict: "Safe",
      merchantWarning: MERCHANT_VERIFICATION_WARNING,
    };
  }

  let width = 0;
  let height = 0;
  let rgbaData: Buffer;
  let scanWidth: number;
  let scanHeight: number;

  try {
    const image = sharp(buffer, { limitInputPixels: MAX_QR_PIXELS });
    const meta = await image.metadata();
    width = meta.width ?? 0;
    height = meta.height ?? 0;

    if (
      width < MIN_QR_DIMENSION ||
      height < MIN_QR_DIMENSION ||
      width > MAX_QR_DIMENSION ||
      height > MAX_QR_DIMENSION ||
      width * height > MAX_QR_PIXELS
    ) {
      return {
        decodingStatus: "Invalid Image",
        imageMetadata: { mimeType, width, height, sizeBytes: buffer.length },
        codesFound: 0,
        findings: [],
        overallRiskScore: 0,
        overallVerdict: "Safe",
        merchantWarning: MERCHANT_VERIFICATION_WARNING,
      };
    }

    const resized =
      width > 1600 || height > 1600
        ? image.resize(1600, 1600, { fit: "inside", withoutEnlargement: true })
        : image;

    const raw = await resized
      .flatten({ background: "#ffffff" })
      .ensureAlpha()
      .raw()
      .toBuffer({ resolveWithObject: true });

    rgbaData = raw.data;
    scanWidth = raw.info.width;
    scanHeight = raw.info.height;
  } catch {
    return {
      decodingStatus: "Invalid Image",
      imageMetadata: { mimeType, width: 0, height: 0, sizeBytes: buffer.length },
      codesFound: 0,
      findings: [],
      overallRiskScore: 0,
      overallVerdict: "Safe",
      merchantWarning: MERCHANT_VERIFICATION_WARNING,
    };
  }

  const payloads = extractMultipleQrCodes(
    new Uint8ClampedArray(rgbaData.buffer, rgbaData.byteOffset, rgbaData.byteLength),
    scanWidth,
    scanHeight
  );

  if (payloads.length === 0) {
    return {
      decodingStatus: "No QR Found",
      imageMetadata: { mimeType, width, height, sizeBytes: buffer.length },
      codesFound: 0,
      findings: [],
      overallRiskScore: 0,
      overallVerdict: "Safe",
      merchantWarning: MERCHANT_VERIFICATION_WARNING,
    };
  }

  const findings = await Promise.all(
    payloads.map((p, idx) => analyzeQrPayload(p, idx + 1, options))
  );

  const overallRiskScore = findings.reduce(
    (max, f) => Math.max(max, f.riskScore),
    0
  );

  return {
    decodingStatus: "Decoded",
    imageMetadata: { mimeType, width, height, sizeBytes: buffer.length },
    codesFound: findings.length,
    findings,
    overallRiskScore,
    overallVerdict: deriveVerdict(overallRiskScore),
    merchantWarning: MERCHANT_VERIFICATION_WARNING,
  };
}
