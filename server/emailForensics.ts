/**
 * Email Forensics & Header Analyzer for ScamShield AI (VerityCheck).
 *
 * Security & accuracy principles:
 * - Operates strictly on user-pasted headers, source, and metadata—never requires
 *   personal Gmail/OAuth access.
 * - Never executes, renders, or downloads attachments; flags risky formats and
 *   MIME mismatches based on metadata without falsely claiming confirmed malware.
 * - Never labels an email fraudulent solely because Reply-To differs from From.
 * - Distinguishes Pass, Fail, Neutral, None, Unknown, and Not Provided strictly
 *   from header evidence, and reminds users that passing SPF/DKIM/DMARC does
 *   not guarantee an email is legitimate.
 */

import { domainToUnicode } from "node:url";
import { parse as parseDomain } from "tldts";
import type {
  AttachmentWarning,
  EmailAttachmentMetadata,
  EmailAuthResult,
  EmailAuthStatus,
  EmailForensicInput,
  EmailForensicReport,
} from "../src/types.ts";
import { SUSPICIOUS_TLDS } from "./urlIntelligence.ts";

const FREE_WEBMAIL_DOMAINS = new Set([
  "gmail.com",
  "yahoo.com",
  "outlook.com",
  "hotmail.com",
  "aol.com",
  "icloud.com",
  "proton.me",
  "protonmail.com",
  "mail.com",
  "gmx.com",
  "yandex.com",
  "zoho.com",
]);

const PROTECTED_ENTITY_MAP: Array<{
  entity: string;
  keywords: string[];
  officialDomains: string[];
}> = [
  { entity: "PayPal", keywords: ["paypal"], officialDomains: ["paypal.com"] },
  { entity: "Apple", keywords: ["apple", "icloud"], officialDomains: ["apple.com", "icloud.com"] },
  { entity: "Microsoft", keywords: ["microsoft", "office 365", "outlook"], officialDomains: ["microsoft.com", "outlook.com", "office.com"] },
  { entity: "Google", keywords: ["google", "workspace", "gmail"], officialDomains: ["google.com", "accounts.google.com", "gmail.com"] },
  { entity: "Amazon", keywords: ["amazon", "aws"], officialDomains: ["amazon.com", "amazon.co.uk", "amazon.in"] },
  { entity: "Chase", keywords: ["chase", "jpmorgan"], officialDomains: ["chase.com", "jpmorgan.com", "jpmorganchase.com"] },
  { entity: "Bank / Financial Institution", keywords: ["bank", "security team", "fraud department", "billing department", "payroll", "hr department"], officialDomains: [] },
  { entity: "IRS / Tax Authority", keywords: ["irs", "tax authority", "income tax"], officialDomains: ["irs.gov", "incometax.gov.in"] },
  { entity: "DHL / Courier", keywords: ["dhl", "fedex", "ups", "usps"], officialDomains: ["dhl.com", "fedex.com", "ups.com", "usps.com"] },
];

const HIGH_RISK_EXTENSIONS = new Set([
  "exe",
  "scr",
  "bat",
  "cmd",
  "com",
  "pif",
  "vbs",
  "vbe",
  "js",
  "jse",
  "wsf",
  "wsh",
  "ps1",
  "hta",
  "msi",
  "jar",
  "lnk",
  "iso",
  "img",
  "reg",
  "apk",
  "dll",
]);

const MACRO_OR_SCRIPT_EXTENSIONS = new Set([
  "docm",
  "xlsm",
  "pptm",
  "dotm",
  "xltm",
  "html",
  "htm",
  "svg",
]);

const ARCHIVE_EXTENSIONS = new Set(["zip", "rar", "7z", "cab", "gz", "tar"]);

const EXPECTED_MIME_PREFIXES: Record<string, string[]> = {
  pdf: ["application/pdf"],
  txt: ["text/plain"],
  csv: ["text/csv", "application/vnd.ms-excel", "text/plain"],
  png: ["image/png"],
  jpg: ["image/jpeg"],
  jpeg: ["image/jpeg"],
  docx: [
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  ],
  xlsx: ["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"],
  zip: ["application/zip", "application/x-zip-compressed"],
};

export const AUTH_CAVEAT_NOTE =
  "Passing SPF, DKIM, and DMARC confirms domain/server alignment—it does not guarantee the email content is legitimate or safe.";

/** Unfolds RFC 5322 multi-line headers into a normalized lowercase-key header map. */
export function parseRawHeaders(rawHeaders: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  if (!rawHeaders.trim()) return map;

  const unfolded = rawHeaders.replace(/\r?\n[ \t]+/g, " ");
  const lines = unfolded.split(/\r?\n/);

  for (const line of lines) {
    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) continue;
    const name = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    if (!/^[a-z0-9-]+$/.test(name)) continue;
    const existing = map.get(name) ?? [];
    existing.push(value);
    map.set(name, existing);
  }
  return map;
}

/** Splits pasted full email source (headers + blank line + body) when raw source is provided. */
export function splitRawEmailSource(rawSource: string): {
  headersText: string;
  bodyText: string;
  looksLikeRawEmail: boolean;
} {
  const normalized = rawSource.replace(/\r\n/g, "\n").trim();
  if (!normalized) {
    return { headersText: "", bodyText: "", looksLikeRawEmail: false };
  }

  const splitIdx = normalized.indexOf("\n\n");
  const candidateHeaderBlock =
    splitIdx !== -1 ? normalized.slice(0, splitIdx) : normalized;

  const hasEmailHeaders =
    /^(from|received|return-path|authentication-results|subject|date|message-id|reply-to|dkim-signature):/im.test(
      candidateHeaderBlock
    );

  if (!hasEmailHeaders) {
    return { headersText: "", bodyText: normalized, looksLikeRawEmail: false };
  }

  return {
    headersText: candidateHeaderBlock,
    bodyText: splitIdx !== -1 ? normalized.slice(splitIdx + 2).trim() : "",
    looksLikeRawEmail: true,
  };
}

/** Extracts display name, email address, and registered PSL domain from an address header. */
export function parseEmailIdentity(rawField: string): {
  displayName: string;
  address: string;
  domain: string;
  registeredDomain: string;
} {
  const trimmed = rawField.trim();
  if (!trimmed) {
    return { displayName: "", address: "", domain: "", registeredDomain: "" };
  }

  const angleMatch = trimmed.match(/^(.*?)<\s*([^<>\s]+@[^<>\s]+)\s*>/);
  let displayName = "";
  let address = "";

  if (angleMatch) {
    displayName = angleMatch[1].trim().replace(/^["']|["']$/g, "");
    address = angleMatch[2].trim().toLowerCase();
  } else {
    const bareMatch = trimmed.match(
      /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/
    );
    if (bareMatch) {
      address = bareMatch[1].toLowerCase();
      displayName = trimmed
        .replace(bareMatch[0], "")
        .replace(/[<>"]/g, "")
        .trim();
    } else {
      displayName = trimmed;
    }
  }

  const domain = address.includes("@") ? address.split("@")[1] ?? "" : "";
  const registeredDomain = domain
    ? parseDomain(domain, { allowPrivateDomains: true })?.domain || domain
    : "";

  return { displayName, address, domain, registeredDomain };
}

function mapAuthToken(rawToken: string): EmailAuthStatus {
  const token = rawToken.trim().toLowerCase();
  if (token === "pass") return "Pass";
  if (
    token === "fail" ||
    token === "softfail" ||
    token === "hardfail" ||
    token === "permerror" ||
    token === "temperror"
  ) {
    return "Fail";
  }
  if (token === "neutral") return "Neutral";
  if (token === "none") return "None";
  return "Unknown";
}

function extractAuthMechanism(
  authHeaders: string[],
  receivedSpfHeaders: string[],
  hasDkimSignature: boolean,
  hasAnyHeaders: boolean,
  mechanism: "SPF" | "DKIM" | "DMARC"
): EmailAuthResult {
  if (!hasAnyHeaders) {
    return {
      mechanism,
      status: "Not Provided",
      evidence: "No raw email headers were provided to inspect.",
    };
  }

  const combinedAuth = authHeaders.join(" ; ");
  const key = mechanism.toLowerCase();
  const regex = new RegExp(`\\b${key}=([a-z]+)(?:\\s*\\(([^)]*)\\))?`, "i");
  const match = combinedAuth.match(regex);

  if (match) {
    const status = mapAuthToken(match[1]);
    const detail = match[2] ? ` (${match[2]})` : "";
    return {
      mechanism,
      status,
      evidence: `Authentication-Results reported ${key}=${match[1].toLowerCase()}${detail}.`,
    };
  }

  if (mechanism === "SPF" && receivedSpfHeaders.length > 0) {
    const spfLine = receivedSpfHeaders[0];
    const spfMatch = spfLine.match(
      /^(pass|fail|softfail|neutral|none|permerror|temperror)\b/i
    );
    if (spfMatch) {
      return {
        mechanism: "SPF",
        status: mapAuthToken(spfMatch[1]),
        evidence: `Received-SPF header reported '${spfMatch[1].toLowerCase()}'.`,
      };
    }
    return {
      mechanism: "SPF",
      status: "Unknown",
      evidence: `Received-SPF header present but status could not be parsed cleanly.`,
    };
  }

  if (mechanism === "DKIM" && hasDkimSignature) {
    return {
      mechanism: "DKIM",
      status: "Unknown",
      evidence:
        "DKIM-Signature header is present, but no verifying Authentication-Results header was found.",
    };
  }

  return {
    mechanism,
    status: "Not Provided",
    evidence: `No ${mechanism} result was found in the provided headers.`,
  };
}

/** Inspects email attachment metadata without executing, rendering, or downloading files. */
export function inspectAttachmentMetadata(
  attachments: EmailAttachmentMetadata[]
): AttachmentWarning[] {
  return attachments
    .filter((att) => Boolean(att && typeof att.filename === "string" && att.filename.trim()))
    .slice(0, 10)
    .map((att) => {
      const filename = att.filename.trim();
      const lower = filename.toLowerCase();
      const segments = lower.split(".").filter(Boolean);
      const ext = segments.length > 1 ? segments[segments.length - 1] : "";
      const prevExt = segments.length > 2 ? segments[segments.length - 2] : "";
      const mime = att.mimeType?.trim().toLowerCase() || undefined;
      const warnings: string[] = [];
      let riskLevel: "High" | "Medium" | "Low" = "Low";

      if (HIGH_RISK_EXTENSIONS.has(ext)) {
        riskLevel = "High";
        warnings.push(
          `Potentially risky executable or script file format (.${ext})—do not open unless verified and scanned.`
        );
      } else if (MACRO_OR_SCRIPT_EXTENSIONS.has(ext)) {
        riskLevel = "Medium";
        warnings.push(
          `Macro-enabled or active HTML/SVG attachment (.${ext}) commonly used in phishing or script smuggling.`
        );
      } else if (ARCHIVE_EXTENSIONS.has(ext)) {
        riskLevel = "Medium";
        warnings.push(
          `Archive container (.${ext}) can conceal nested executable files from email filters.`
        );
      }

      const documentPreviewExts = new Set(["pdf", "doc", "docx", "xls", "xlsx", "txt", "png", "jpg"]);
      if (
        segments.length >= 3 &&
        documentPreviewExts.has(prevExt) &&
        (HIGH_RISK_EXTENSIONS.has(ext) || MACRO_OR_SCRIPT_EXTENSIONS.has(ext))
      ) {
        riskLevel = "High";
        warnings.push(
          `Double-extension naming pattern (.${prevExt}.${ext}) often used to disguise executables as documents.`
        );
      }

      if (mime && ext && EXPECTED_MIME_PREFIXES[ext]) {
        const allowedMimes = EXPECTED_MIME_PREFIXES[ext];
        if (!allowedMimes.some((m) => mime.startsWith(m))) {
          riskLevel = riskLevel === "High" ? "High" : "Medium";
          warnings.push(
            `MIME type (${mime}) does not match the '.${ext}' file extension.`
          );
        }
      }

      if (
        typeof att.sizeBytes === "number" &&
        att.sizeBytes > 0 &&
        att.sizeBytes < 2048 &&
        (ext === "html" || ext === "htm")
      ) {
        riskLevel = riskLevel === "High" ? "High" : "Medium";
        warnings.push(
          "Very small HTML attachment (< 2 KB), a common pattern in credential redirect stubs."
        );
      }

      if (warnings.length === 0) {
        warnings.push(
          "No high-risk extension or MIME mismatch detected in metadata (metadata check is not an antivirus scan)."
        );
      }

      return {
        filename,
        extension: ext ? `.${ext}` : "(none)",
        mimeType: mime,
        sizeBytes: att.sizeBytes,
        riskLevel,
        warnings,
      };
    });
}

/**
 * Runs complete passive Email Forensics on metadata, raw headers, pasted source,
 * and attachment metadata without touching external mailboxes or files.
 */
export function analyzeEmailForensics(params: {
  senderInfo?: string;
  subject?: string;
  content?: string;
  emailMeta?: EmailForensicInput;
}): {
  report: EmailForensicReport;
  effectiveSenderInfo: string;
  effectiveSubject: string;
  effectiveBody: string;
} {
  const meta = params.emailMeta ?? {};
  const rawSourceSplit = meta.rawEmailSource
    ? splitRawEmailSource(meta.rawEmailSource)
    : { headersText: "", bodyText: "", looksLikeRawEmail: false };

  const combinedHeadersText = [rawSourceSplit.headersText, meta.rawHeaders ?? ""]
    .filter((s) => s.trim().length > 0)
    .join("\n");

  const headerMap = parseRawHeaders(combinedHeadersText);
  const hasAnyHeaders = headerMap.size > 0;

  const headerFrom = headerMap.get("from")?.[0] ?? "";
  const headerReplyTo = headerMap.get("reply-to")?.[0] ?? "";
  const headerReturnPath = headerMap.get("return-path")?.[0] ?? "";
  const headerSubject = headerMap.get("subject")?.[0] ?? "";
  const headerMessageId = headerMap.get("message-id")?.[0] ?? "";
  const authResultsHeaders = [
    ...(headerMap.get("authentication-results") ?? []),
    ...(headerMap.get("arc-authentication-results") ?? []),
  ];
  const receivedSpfHeaders = headerMap.get("received-spf") ?? [];
  const hasDkimSignature = (headerMap.get("dkim-signature")?.length ?? 0) > 0;
  const receivedHeaders = headerMap.get("received") ?? [];

  const manualSenderCombined = [
    meta.displayName?.trim() ? `"${meta.displayName.trim()}"` : "",
    meta.senderAddress?.trim() ? `<${meta.senderAddress.trim()}>` : "",
  ]
    .filter(Boolean)
    .join(" ");

  const rawFromField =
    manualSenderCombined || params.senderInfo?.trim() || headerFrom;
  const parsedFrom = parseEmailIdentity(rawFromField);
  if (meta.displayName?.trim() && !parsedFrom.displayName) {
    parsedFrom.displayName = meta.displayName.trim();
  }
  if (meta.senderAddress?.trim() && !parsedFrom.address) {
    const fallback = parseEmailIdentity(meta.senderAddress.trim());
    parsedFrom.address = fallback.address;
    parsedFrom.domain = fallback.domain;
    parsedFrom.registeredDomain = fallback.registeredDomain;
  }

  const rawReplyToField = meta.replyToAddress?.trim() || headerReplyTo;
  const parsedReplyTo = parseEmailIdentity(rawReplyToField);

  const replyToMismatch = Boolean(
    parsedFrom.registeredDomain &&
      parsedReplyTo.registeredDomain &&
      parsedFrom.registeredDomain !== parsedReplyTo.registeredDomain
  );

  // Domain & impersonation checks on sender
  const domainIssues: string[] = [];
  let displayNameImpersonation = false;

  if (parsedFrom.domain) {
    const labels = parsedFrom.domain.split(".");
    const tld = labels[labels.length - 1] ?? "";
    if (parsedFrom.domain.includes("xn--")) {
      const decoded = domainToUnicode(parsedFrom.domain);
      domainIssues.push(
        `Sender domain uses Punycode/IDN encoding (${parsedFrom.domain} → ${decoded}).`
      );
    }
    if (SUSPICIOUS_TLDS.has(tld)) {
      domainIssues.push(
        `Sender domain (${parsedFrom.domain}) uses a high-abuse TLD (.${tld}).`
      );
    }
    if (parsedFrom.domain.split("-").length >= 3) {
      domainIssues.push(
        `Sender domain (${parsedFrom.domain}) uses multiple hyphens typical of lookalike domains.`
      );
    }

    const displayAndSubject = `${parsedFrom.displayName} ${params.subject || headerSubject}`.toLowerCase();
    for (const entry of PROTECTED_ENTITY_MAP) {
      const matchesEntity = entry.keywords.some((kw) =>
        displayAndSubject.includes(kw)
      );
      if (!matchesEntity) continue;
      const isOfficial = entry.officialDomains.includes(
        parsedFrom.registeredDomain
      );
      if (!isOfficial && FREE_WEBMAIL_DOMAINS.has(parsedFrom.registeredDomain)) {
        displayNameImpersonation = true;
        domainIssues.push(
          `Display name or subject references ${entry.entity}, but the sender uses a free webmail provider (${parsedFrom.registeredDomain}).`
        );
        break;
      }
      if (
        !isOfficial &&
        entry.officialDomains.length > 0 &&
        parsedFrom.displayName
      ) {
        displayNameImpersonation = true;
        domainIssues.push(
          `Display name '${parsedFrom.displayName}' references ${entry.entity} while sending from unrelated domain '${parsedFrom.registeredDomain}'.`
        );
        break;
      }
    }

    // Check display name pretending to be an email address that disagrees with actual sender
    const embeddedEmailInDisplay = parsedFrom.displayName.match(
      /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/
    );
    if (
      embeddedEmailInDisplay &&
      embeddedEmailInDisplay[1].toLowerCase() !== parsedFrom.address
    ) {
      displayNameImpersonation = true;
      domainIssues.push(
        `Display name embeds a different email address (${embeddedEmailInDisplay[1]}) than the actual From address (${parsedFrom.address}).`
      );
    }
  }

  if (parsedFrom.address) {
    const localPart = parsedFrom.address.split("@")[0] ?? "";
    if (/\d{5,}/.test(localPart) || localPart.length > 36) {
      domainIssues.push(
        `Unusual sender local-part (${localPart}) with long or automated numeric sequence.`
      );
    }
  }

  const spfResult = extractAuthMechanism(
    authResultsHeaders,
    receivedSpfHeaders,
    hasDkimSignature,
    hasAnyHeaders,
    "SPF"
  );
  const dkimResult = extractAuthMechanism(
    authResultsHeaders,
    receivedSpfHeaders,
    hasDkimSignature,
    hasAnyHeaders,
    "DKIM"
  );
  const dmarcResult = extractAuthMechanism(
    authResultsHeaders,
    receivedSpfHeaders,
    hasDkimSignature,
    hasAnyHeaders,
    "DMARC"
  );

  const headerFlags: string[] = [];
  if (replyToMismatch) {
    headerFlags.push(
      `Reply-To domain (${parsedReplyTo.registeredDomain}) differs from From domain (${parsedFrom.registeredDomain})—verify independently, as mismatches occur in both phishing and legitimate third-party mailers.`
    );
  }

  const parsedReturnPath = parseEmailIdentity(headerReturnPath);
  if (
    parsedFrom.registeredDomain &&
    parsedReturnPath.registeredDomain &&
    parsedFrom.registeredDomain !== parsedReturnPath.registeredDomain
  ) {
    headerFlags.push(
      `Return-Path domain (${parsedReturnPath.registeredDomain}) differs from From domain (${parsedFrom.registeredDomain}).`
    );
  }

  if (hasAnyHeaders && !headerMessageId) {
    headerFlags.push("Message-ID header is missing from raw headers.");
  }

  for (const authRes of [spfResult, dkimResult, dmarcResult]) {
    if (authRes.status === "Fail") {
      headerFlags.push(`${authRes.mechanism} authentication failed: ${authRes.evidence}`);
    }
  }

  const attachments = inspectAttachmentMetadata(meta.attachments ?? []);

  let senderSummary = "No sender address was provided.";
  if (parsedFrom.address) {
    if (displayNameImpersonation || domainIssues.length > 0) {
      senderSummary = `Sender ${parsedFrom.address} shows impersonation or domain anomalies that require caution.`;
    } else if (replyToMismatch) {
      senderSummary = `Sender ${parsedFrom.address} has a Reply-To mismatch (${parsedReplyTo.address}); mismatch alone is not proof of fraud, so evaluate alongside content and authentication.`;
    } else {
      senderSummary = `Sender ${parsedFrom.address} shows no syntax or impersonation anomalies in the provided fields.`;
    }
  }

  const effectiveSenderInfo =
    params.senderInfo?.trim() ||
    rawFromField ||
    parsedFrom.address;
  const effectiveSubject = params.subject?.trim() || headerSubject;
  const effectiveBody =
    params.content?.trim() || rawSourceSplit.bodyText;

  return {
    report: {
      senderIdentity: {
        displayName: parsedFrom.displayName || "(none)",
        senderAddress: parsedFrom.address || "(not provided)",
        senderDomain: parsedFrom.registeredDomain || "(unknown)",
        replyToAddress: parsedReplyTo.address || "(not provided)",
        replyToDomain: parsedReplyTo.registeredDomain || "(unknown)",
        replyToMismatch,
        displayNameImpersonation,
        domainIssues,
        summary: senderSummary,
      },
      authentication: {
        results: [spfResult, dkimResult, dmarcResult],
        rawAuthenticationResults: authResultsHeaders[0],
        returnPath: headerReturnPath || undefined,
        messageId: headerMessageId || undefined,
        replyToHeader: headerReplyTo || undefined,
        receivedHopCount: receivedHeaders.length,
        receivedSummary: receivedHeaders.slice(0, 4),
        caveatNote: AUTH_CAVEAT_NOTE,
      },
      attachments,
      headerFlags,
      extractedSubject: headerSubject || undefined,
      extractedBodyPreview: rawSourceSplit.bodyText
        ? rawSourceSplit.bodyText.slice(0, 280)
        : undefined,
      parsedFromRawSource: rawSourceSplit.looksLikeRawEmail,
    },
    effectiveSenderInfo,
    effectiveSubject,
    effectiveBody,
  };
}
