/**
 * Website Intelligence & URL Scanner engine for ScamShield AI (VerityCheck).
 *
 * Security model:
 * - Never executes JavaScript, downloads website files, or opens URLs in a browser.
 * - Uses Public Suffix List (PSL) parsing via `tldts` so subdomains containing
 *   trusted brand names (e.g. login.example.com.evil.test) are never mistaken
 *   for the registered owner.
 * - Protects against SSRF and DNS rebinding by rejecting non-HTTP(S) schemes,
 *   blocking localhost/private/link-local/reserved IPv4 & IPv6 ranges, resolving
 *   DNS prior to any socket connection, pinning connections to validated public
 *   IPs, and revalidating every redirect hop.
 * - Never fabricates threat-intelligence results: unconfigured or unreachable
 *   providers report "Not Verified", "Unknown", or "Unavailable" (never "Safe").
 */

import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { domainToUnicode } from "node:url";
import { parse as parseDomain } from "tldts";
import type {
  BrandImpersonationResult,
  DomainStructure,
  RedirectAnalysis,
  RedirectHop,
  RiskVerdict,
  ThreatIntelligenceReport,
  ThreatProviderStatus,
  UrlIndicator,
  UrlInspection,
} from "../src/types.ts";

export const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "rb.gy",
  "cutt.ly",
  "shorturl.at",
  "ow.ly",
  "is.gd",
  "goo.gl",
  "buff.ly",
  "rebrand.ly",
  "tiny.cc",
  "t.ly",
  "lnkd.in",
  "surl.li",
]);

export const SUSPICIOUS_TLDS = new Set([
  "xyz",
  "top",
  "club",
  "online",
  "site",
  "icu",
  "vip",
  "click",
  "link",
  "buzz",
  "work",
  "support",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "cam",
  "shop",
  "cfd",
  "sbs",
  "loan",
  "win",
  "bid",
  "rest",
  "zip",
  "mov",
]);

export const SUSPICIOUS_URL_KEYWORDS = [
  "login",
  "signin",
  "verify",
  "verification",
  "secure",
  "security",
  "update",
  "billing",
  "wallet",
  "claim",
  "reward",
  "prize",
  "refund",
  "suspended",
  "unlock",
  "confirm",
  "auth",
  "account",
  "invoice",
  "otp",
  "password",
  "sso",
  "webmail",
];

const REDIRECT_QUERY_KEYS = new Set([
  "redirect",
  "redirect_uri",
  "redirect_url",
  "next",
  "url",
  "target",
  "return",
  "return_to",
  "dest",
  "destination",
  "continue",
  "goto",
]);

const RISKY_DOWNLOAD_EXTENSIONS = [
  ".exe",
  ".scr",
  ".bat",
  ".cmd",
  ".msi",
  ".apk",
  ".dmg",
  ".iso",
  ".vbs",
  ".ps1",
  ".zip",
  ".rar",
];

/** Curated brand ownership table used for impersonation and typosquatting checks. */
const PROTECTED_BRANDS: Array<{
  brand: string;
  tokens: string[];
  officialDomains: string[];
}> = [
  { brand: "Apple", tokens: ["apple", "appleid", "icloud"], officialDomains: ["apple.com", "icloud.com"] },
  { brand: "Google", tokens: ["google", "gmail", "youtube"], officialDomains: ["google.com", "gmail.com", "youtube.com", "googleapis.com"] },
  { brand: "Microsoft", tokens: ["microsoft", "outlook", "office365", "onedrive"], officialDomains: ["microsoft.com", "live.com", "outlook.com", "office.com"] },
  { brand: "PayPal", tokens: ["paypal"], officialDomains: ["paypal.com", "paypal.me"] },
  { brand: "Amazon", tokens: ["amazon"], officialDomains: ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca"] },
  { brand: "Chase", tokens: ["chase", "jpmorgan"], officialDomains: ["chase.com", "jpmorgan.com", "jpmorganchase.com"] },
  { brand: "Bank of America", tokens: ["bankofamerica"], officialDomains: ["bankofamerica.com"] },
  { brand: "Wells Fargo", tokens: ["wellsfargo"], officialDomains: ["wellsfargo.com"] },
  { brand: "Netflix", tokens: ["netflix"], officialDomains: ["netflix.com"] },
  { brand: "Meta / Facebook", tokens: ["facebook", "instagram", "whatsapp"], officialDomains: ["facebook.com", "instagram.com", "whatsapp.com", "meta.com"] },
  { brand: "Coinbase", tokens: ["coinbase"], officialDomains: ["coinbase.com"] },
  { brand: "Binance", tokens: ["binance"], officialDomains: ["binance.com", "binance.us"] },
  { brand: "DHL", tokens: ["dhl"], officialDomains: ["dhl.com"] },
  { brand: "FedEx", tokens: ["fedex"], officialDomains: ["fedex.com"] },
  { brand: "UPS", tokens: ["ups-track", "upsdelivery"], officialDomains: ["ups.com"] },
  { brand: "USPS", tokens: ["usps"], officialDomains: ["usps.com"] },
  { brand: "IRS", tokens: ["irs-gov", "irstax"], officialDomains: ["irs.gov"] },
  { brand: "Stripe", tokens: ["stripe"], officialDomains: ["stripe.com"] },
];

/** Safe RFC 2606 / documentation-domain malicious fixtures for deterministic testing. */
const KNOWN_MALICIOUS_FIXTURES = new Map<string, string>([
  ["malicious-fixture.example.test", "Matched known phishing fixture (malicious-fixture.example.test)"],
  ["phish-demo.invalid", "Matched known phishing fixture (phish-demo.invalid)"],
  ["malware-test.example", "Matched known malware payload fixture (malware-test.example)"],
  ["credential-trap.example.test", "Matched known credential-theft fixture (credential-trap.example.test)"],
]);

const INTERNAL_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
  "metadata.azure.internal",
  "instance-data",
]);

function stripIpv6Brackets(host: string): string {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

export function isIpAddress(host: string): boolean {
  const clean = stripIpv6Brackets(host);
  return net.isIP(clean) !== 0;
}

/**
 * Checks whether an IPv4 address belongs to a public unicast routable range.
 * Blocks 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
 * 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15,
 * 198.51.100.0/24, 203.0.113.0/24, and >= 224.0.0.0/4 (multicast/reserved).
 */
function isPublicIpv4(ip: string): boolean {
  const octets = ip.split(".").map((n) => Number(n));
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b, c] = octets;
  if (a === 0) return false;
  if (a === 10) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  if (a >= 224) return false;
  return true;
}

/**
 * Validates that an IPv4 or IPv6 address is safe for outbound server inspection
 * (blocks loopback, unspecified, link-local, unique-local, multicast, and
 * IPv4-mapped IPv6 addresses resolving to private ranges).
 */
export function isPublicIpAddress(rawIp: string): boolean {
  const ip = stripIpv6Brackets(rawIp).toLowerCase();
  const family = net.isIP(ip);
  if (family === 4) {
    return isPublicIpv4(ip);
  }
  if (family === 6) {
    if (ip === "::" || ip === "::1") return false;
    if (ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("ff")) {
      return false;
    }
    const mappedDotted = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mappedDotted) {
      return isPublicIpv4(mappedDotted[1]);
    }
    // URL parser normalizes `::ffff:127.0.0.1` to hex form `::ffff:7f00:1`
    const mappedHex = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPublicIpv4(ipv4);
    }
    if (ip.startsWith("2001:db8:") || ip.startsWith("64:ff9b:") || ip.startsWith("100::")) {
      return false;
    }
    return true;
  }
  return false;
}

/** Evaluates whether a parsed URL targets localhost, internal hostnames, or non-public IPs. */
export function evaluateSsrfSafety(parsed: URL): { blocked: boolean; reason?: string } {
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      blocked: true,
      reason: `Blocked non-HTTP(S) URI scheme (${parsed.protocol})`,
    };
  }

  const host = stripIpv6Brackets(parsed.hostname.toLowerCase()).replace(/\.+$/, "");
  if (!host) {
    return { blocked: true, reason: "Missing destination hostname" };
  }

  if (
    INTERNAL_HOSTNAMES.has(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa")
  ) {
    return {
      blocked: true,
      reason: `Blocked internal or localhost destination (${host})`,
    };
  }

  if (net.isIP(host) !== 0 && !isPublicIpAddress(host)) {
    return {
      blocked: true,
      reason: `Blocked private, loopback, link-local, or reserved IP destination (${host})`,
    };
  }

  return { blocked: false };
}

function normalizeConfusables(input: string): string {
  const charMap: Record<string, string> = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    а: "a",
    е: "e",
    о: "o",
    р: "p",
    с: "c",
    і: "i",
    х: "x",
    у: "y",
    κ: "k",
    ν: "v",
    ο: "o",
    α: "a",
    ε: "e",
  };
  let out = "";
  for (const ch of input.toLowerCase()) {
    out += charMap[ch] ?? ch;
  }
  return out.replace(/rn/g, "m").replace(/vv/g, "w");
}

function levenshtein(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array<number>(b.length + 1).fill(0)
  );
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[a.length][b.length];
}

function detectBrandImpersonation(
  hostname: string,
  registeredDomain: string,
  domainLabel: string,
  subdomain: string,
  pathAndQuery: string,
  unicodeHostname: string
): BrandImpersonationResult {
  const suspectedBrands = new Set<string>();
  const reasons: string[] = [];

  const normalizedSubdomain = normalizeConfusables(subdomain);
  const normalizedDomainLabel = normalizeConfusables(domainLabel);
  const normalizedUnicode = normalizeConfusables(unicodeHostname);
  const lowerPath = pathAndQuery.toLowerCase();

  for (const entry of PROTECTED_BRANDS) {
    if (entry.officialDomains.includes(registeredDomain)) {
      continue;
    }

    const tokenInSubdomain = entry.tokens.some((tok) =>
      normalizedSubdomain.includes(tok)
    );
    if (tokenInSubdomain) {
      suspectedBrands.add(entry.brand);
      reasons.push(
        `Places '${entry.brand}' in the subdomain (${subdomain}) while the true registered owner is '${registeredDomain}'`
      );
      continue;
    }

    const tokenInLabel = entry.tokens.some(
      (tok) =>
        normalizedDomainLabel.includes(tok) ||
        normalizedUnicode.split(".")[0]?.includes(tok)
    );
    if (tokenInLabel) {
      suspectedBrands.add(entry.brand);
      reasons.push(
        `Embeds '${entry.brand}' inside an unrelated registered domain (${registeredDomain})`
      );
      continue;
    }

    // Check close lookalike typosquatting / character substitution on the primary label
    const cleanLabel = normalizedDomainLabel.replace(/-/g, "");
    const typoMatch = entry.tokens.some(
      (tok) =>
        tok.length >= 5 &&
        Math.abs(cleanLabel.length - tok.length) <= 1 &&
        levenshtein(cleanLabel, tok) === 1
    );
    if (typoMatch) {
      suspectedBrands.add(entry.brand);
      reasons.push(
        `Domain '${hostname}' closely mimics '${entry.brand}' via lookalike character substitution`
      );
      continue;
    }

    // Brand mentioned in path on a suspicious or unrelated domain alongside login lures
    const tokenInPath = entry.tokens.some(
      (tok) => tok.length >= 5 && lowerPath.includes(tok)
    );
    if (tokenInPath && SUSPICIOUS_URL_KEYWORDS.some((kw) => lowerPath.includes(kw))) {
      suspectedBrands.add(entry.brand);
      reasons.push(
        `Targets '${entry.brand}' inside the URL path on an unrelated domain (${registeredDomain})`
      );
    }
  }

  return {
    detected: suspectedBrands.size > 0,
    suspectedBrands: Array.from(suspectedBrands),
    reason: reasons.join("; "),
  };
}

function buildDefaultThreatIntel(
  ssrfBlocked: boolean,
  registeredDomain: string
): ThreatIntelligenceReport {
  const localMatch = KNOWN_MALICIOUS_FIXTURES.get(registeredDomain);
  if (ssrfBlocked) {
    return {
      overallStatus: "Suspicious",
      safeBrowsing: {
        provider: "Google Safe Browsing / Web Risk",
        status: "Blocked (Unsafe Destination)",
        summary: "Skipped outbound lookup because destination targets an internal or non-public address.",
      },
      dns: {
        status: "Blocked (Unsafe Destination)",
        hasA: false,
        hasAAAA: false,
        hasMX: false,
        hasTXT: false,
        summary: "Skipped DNS lookup for internal/SSRF-blocked destination.",
      },
      registration: {
        status: "Blocked (Unsafe Destination)",
        summary: "Skipped registration lookup for internal/SSRF-blocked destination.",
      },
      certificate: {
        status: "Blocked (Unsafe Destination)",
        summary: "Skipped TLS inspection for internal/SSRF-blocked destination.",
      },
      localFeed: {
        provider: "ScamShield Fixture Feed",
        status: localMatch ? "Match Found" : "No Match Found",
        summary: localMatch ?? "No local malicious-fixture match.",
      },
    };
  }

  return {
    overallStatus: localMatch ? "Malicious" : "Unverified",
    safeBrowsing: {
      provider: "Google Safe Browsing / Web Risk",
      status: "Not Verified",
      summary: "Live Safe Browsing lookup not run (passive mode or API key not configured).",
    },
    dns: {
      status: "Not Verified",
      hasA: false,
      hasAAAA: false,
      hasMX: false,
      hasTXT: false,
      summary: "Live DNS inspection not run.",
    },
    registration: {
      status: "Not Verified",
      summary: "Live RDAP registration lookup not run.",
    },
    certificate: {
      status: "Not Verified",
      summary: "Live TLS certificate inspection not run.",
    },
    localFeed: {
      provider: "ScamShield Fixture Feed",
      status: localMatch ? "Match Found" : "No Match Found",
      summary: localMatch ?? "No local malicious-fixture match.",
    },
  };
}

function scoreInspection(
  indicators: UrlIndicator[],
  ssrfBlocked: boolean,
  brandImpersonation: BrandImpersonationResult,
  threatIntelligence: ThreatIntelligenceReport,
  redirectAnalysis: RedirectAnalysis
): { score: number; verdict: RiskVerdict; recommendations: string[] } {
  let score = 0;
  for (const ind of indicators) {
    score += ind.severity === "High" ? 24 : ind.severity === "Medium" ? 13 : 6;
  }

  if (ssrfBlocked) score = Math.max(score, 85);
  if (indicators.some((i) => i.code === "URL_SHORTENER")) score = Math.max(score, 25);
  if (brandImpersonation.detected) score = Math.max(score + 15, 72);
  if (threatIntelligence.localFeed.status === "Match Found") score = Math.max(score, 92);
  if (threatIntelligence.safeBrowsing.status === "Match Found") score = Math.max(score, 95);
  if (redirectAnalysis.status === "Blocked (SSRF Protection)") score = Math.max(score, 90);
  if (redirectAnalysis.crossDomainRedirect) score += 15;

  score = Math.max(0, Math.min(100, score));

  const verdict: RiskVerdict =
    score >= 70
      ? "High Risk"
      : score >= 40
        ? "Suspicious"
        : score >= 20
          ? "Low Risk"
          : "Safe";

  const recommendations: string[] = [];
  if (ssrfBlocked || redirectAnalysis.status === "Blocked (SSRF Protection)") {
    recommendations.push(
      "Do not open this link—it targets a localhost, private network, or non-standard URI destination."
    );
  }
  if (brandImpersonation.detected) {
    recommendations.push(
      `Do not enter credentials on this page. Navigate to ${brandImpersonation.suspectedBrands.join(" / ")} manually via a trusted bookmark or official app.`
    );
  }
  if (indicators.some((i) => i.code === "URL_SHORTENER")) {
    recommendations.push(
      "Avoid blindly clicking shortened links from unexpected messages; confirm the final destination first."
    );
  }
  if (recommendations.length === 0) {
    recommendations.push(
      "No high-risk syntax patterns were found, but unverified domains can still be unsafe—confirm the sender before entering passwords or payment details."
    );
  }

  return { score, verdict, recommendations };
}

/**
 * Performs comprehensive, zero-network PSL-aware inspection of a single candidate URL.
 * Preserves all legacy UrlInspection fields while populating Website Intelligence details.
 */
export function inspectSingleUrl(candidate: string): UrlInspection | null {
  const trimmed = candidate.trim().replace(/[),.;!?]+$/, "");
  if (!trimmed || trimmed.length > 2048) return null;

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  const explicitNonWebScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !hasScheme;
  const toParse = hasScheme || explicitNonWebScheme ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(toParse);
  } catch {
    return null;
  }

  const ssrf = evaluateSsrfSafety(parsed);

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    const indicators: UrlIndicator[] = [
      {
        code: "NON_HTTP_SCHEME",
        label: "Non-web or executable URI scheme",
        severity: "High",
        detail: `Uses '${parsed.protocol}' instead of http:// or https://, which can trigger local files or script execution.`,
      },
    ];
    const threatIntelligence = buildDefaultThreatIntel(true, "(non-web scheme)");
    const redirectAnalysis: RedirectAnalysis = {
      status: "Blocked (SSRF Protection)",
      hops: [],
      crossDomainRedirect: false,
      summary: "Non-HTTP(S) URI schemes are rejected and never fetched.",
    };
    const { score, verdict, recommendations } = scoreInspection(
      indicators,
      true,
      { detected: false, suspectedBrands: [], reason: "" },
      threatIntelligence,
      redirectAnalysis
    );
    return {
      rawUrl: trimmed,
      normalizedUrl: trimmed,
      protocol: parsed.protocol.replace(":", ""),
      hostname: parsed.hostname || "(none)",
      registeredDomain: "(non-web scheme)",
      subdomain: "",
      tld: "",
      pathAndQuery: parsed.pathname + parsed.search,
      flags: indicators.map((i) => i.detail),
      riskScore: score,
      verdict,
      indicators,
      ssrfBlocked: true,
      ssrfReason: ssrf.reason,
      threatIntelligence,
      redirectAnalysis,
      recommendations,
    };
  }

  const hostname = stripIpv6Brackets(parsed.hostname.toLowerCase()).replace(/\.+$/, "");
  if (!hostname || (!hostname.includes(".") && !isIpAddress(hostname) && !INTERNAL_HOSTNAMES.has(hostname))) {
    return null;
  }

  const ipBased = isIpAddress(hostname);
  const psl = ipBased
    ? null
    : parseDomain(hostname, { allowPrivateDomains: true });

  const parts = hostname.split(".").filter(Boolean);
  const tld = ipBased ? "" : psl?.publicSuffix || (parts.length > 1 ? parts[parts.length - 1] : "");
  const registeredDomain = ipBased
    ? hostname
    : psl?.domain || (parts.length >= 2 ? `${parts[parts.length - 2]}.${parts[parts.length - 1]}` : hostname);
  const subdomain = ipBased ? "" : psl?.subdomain ?? "";
  const domainLabel = ipBased
    ? hostname
    : psl?.domainWithoutSuffix || (parts.length >= 2 ? parts[parts.length - 2] : hostname);

  const isPunycode = hostname.includes("xn--");
  const unicodeHostname = isPunycode ? domainToUnicode(hostname) : hostname;
  const subdomainDepth = subdomain ? subdomain.split(".").filter(Boolean).length : 0;
  const pathAndQuery = `${parsed.pathname}${parsed.search}` || "/";
  const queryKeys = Array.from(parsed.searchParams.keys());

  const domainStructure: DomainStructure = {
    scheme: parsed.protocol.replace(":", ""),
    subdomain,
    domainLabel,
    publicSuffix: tld,
    registeredDomain,
    port: parsed.port || "",
    path: parsed.pathname || "/",
    queryKeys,
    isIpAddress: ipBased,
    isPunycode,
    unicodeHostname: unicodeHostname !== hostname ? unicodeHostname : undefined,
    subdomainDepth,
  };

  const indicators: UrlIndicator[] = [];

  if (ssrf.blocked) {
    indicators.push({
      code: "SSRF_INTERNAL_DESTINATION",
      label: "Localhost or private network destination",
      severity: "High",
      detail: ssrf.reason ?? "Targets a non-public or internal network address.",
    });
  }

  if (hasScheme && parsed.protocol === "http:") {
    indicators.push({
      code: "UNENCRYPTED_HTTP",
      label: "Unencrypted HTTP connection",
      severity: "Medium",
      detail: "Uses unencrypted HTTP instead of HTTPS; traffic can be intercepted or altered.",
    });
  }

  const authorityPart = trimmed.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "").split(/[/?#]/)[0] ?? "";
  if (parsed.username || parsed.password || authorityPart.includes("@")) {
    indicators.push({
      code: "USERINFO_AT_OBFUSCATION",
      label: "URL userinfo '@' obfuscation",
      severity: "High",
      detail: "Contains '@' in the URL authority segment, hiding the true destination domain to the right of '@'.",
    });
  }

  if (ipBased) {
    indicators.push({
      code: "RAW_IP_HOST",
      label: "Raw IP address host",
      severity: "High",
      detail: "Uses a raw IP address instead of a registered domain name.",
    });
  }

  if (isPunycode) {
    indicators.push({
      code: "PUNYCODE_IDN",
      label: "Punycode / internationalized domain",
      severity: "High",
      detail: `Contains Punycode (xn--) encoding (${hostname}${unicodeHostname !== hostname ? ` → ${unicodeHostname}` : ""}), commonly abused in homograph lookalike attacks.`,
    });
  }

  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(registeredDomain)) {
    indicators.push({
      code: "URL_SHORTENER",
      label: "URL shortener obscures destination",
      severity: "Medium",
      detail: `Uses URL shortener '${registeredDomain}', concealing the true final destination until resolved.`,
    });
  }

  if (tld && SUSPICIOUS_TLDS.has(tld)) {
    indicators.push({
      code: "HIGH_ABUSE_TLD",
      label: `High-abuse top-level domain (.${tld})`,
      severity: "Medium",
      detail: `Uses '.${tld}', a TLD frequently abused in disposable phishing and scam campaigns.`,
    });
  }

  if (subdomainDepth >= 2) {
    indicators.push({
      code: "EXCESSIVE_SUBDOMAINS",
      label: "Excessive or stacked subdomains",
      severity: subdomainDepth >= 3 ? "High" : "Medium",
      detail: `Uses ${subdomainDepth} subdomain levels ('${subdomain}') before '${registeredDomain}', often used to mimic trusted URL paths.`,
    });
  }

  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
    indicators.push({
      code: "UNUSUAL_PORT",
      label: `Non-standard port (:${parsed.port})`,
      severity: "Medium",
      detail: `Specifies unusual web port :${parsed.port} instead of standard HTTP/HTTPS ports.`,
    });
  }

  const brandImpersonation = detectBrandImpersonation(
    hostname,
    registeredDomain,
    domainLabel,
    subdomain,
    pathAndQuery,
    unicodeHostname
  );
  if (brandImpersonation.detected) {
    indicators.push({
      code: "BRAND_IMPERSONATION",
      label: `Possible ${brandImpersonation.suspectedBrands.join(", ")} impersonation`,
      severity: "High",
      detail: brandImpersonation.reason,
    });
  }

  const combinedLower = `${hostname}${parsed.pathname}${parsed.search}`.toLowerCase();
  const matchedKeywords = SUSPICIOUS_URL_KEYWORDS.filter((kw) =>
    combinedLower.includes(kw)
  );
  if (
    matchedKeywords.length > 0 &&
    (subdomainDepth > 0 || SUSPICIOUS_TLDS.has(tld) || hostname.includes("-") || brandImpersonation.detected)
  ) {
    indicators.push({
      code: "CREDENTIAL_PATH_LURE",
      label: "Credential or account-action lures in URL",
      severity: "Medium",
      detail: `Contains credential or action lures in the URL (${matchedKeywords.slice(0, 4).join(", ")}) paired with suspicious host traits.`,
    });
  }

  const redirectParams = queryKeys.filter((k) => {
    const val = parsed.searchParams.get(k)?.toLowerCase() ?? "";
    return REDIRECT_QUERY_KEYS.has(k.toLowerCase()) && (val.includes("http") || val.includes(".") || val.includes("login"));
  });
  if (redirectParams.length > 0) {
    indicators.push({
      code: "OPEN_REDIRECT_PARAM",
      label: "Suspicious redirect parameter",
      severity: "Medium",
      detail: `Includes redirect query parameter (${redirectParams.join(", ")}) that may forward users off-site.`,
    });
  }

  const lowerPath = parsed.pathname.toLowerCase();
  const matchedExt = RISKY_DOWNLOAD_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
  if (matchedExt) {
    indicators.push({
      code: "RISKY_FILE_EXTENSION",
      label: `Executable or archive path (${matchedExt})`,
      severity: "High",
      detail: `URL points directly to a '${matchedExt}' file download.`,
    });
  }

  if (hostname.split("-").length >= 3) {
    indicators.push({
      code: "MULTIPLE_HYPHENS",
      label: "Multiple hyphens in hostname",
      severity: "Low",
      detail: "Contains multiple hyphens in the hostname, a common pattern in lookalike domains.",
    });
  }

  const localMatch = KNOWN_MALICIOUS_FIXTURES.get(registeredDomain);
  if (localMatch) {
    indicators.push({
      code: "KNOWN_MALICIOUS_FIXTURE",
      label: "Matched malicious URL test feed",
      severity: "High",
      detail: localMatch,
    });
  }

  const threatIntelligence = buildDefaultThreatIntel(ssrf.blocked, registeredDomain);
  const redirectAnalysis: RedirectAnalysis = ssrf.blocked
    ? {
        status: "Blocked (SSRF Protection)",
        hops: [],
        crossDomainRedirect: false,
        summary: ssrf.reason ?? "Blocked unsafe destination before network inspection.",
      }
    : {
        status: "Not Checked",
        hops: [],
        crossDomainRedirect: false,
        summary: "Passive inspection only; no outbound HTTP connection attempted.",
      };

  const { score, verdict, recommendations } = scoreInspection(
    indicators,
    ssrf.blocked,
    brandImpersonation,
    threatIntelligence,
    redirectAnalysis
  );

  return {
    rawUrl: trimmed,
    normalizedUrl: parsed.href,
    protocol: parsed.protocol.replace(":", ""),
    hostname,
    registeredDomain,
    subdomain,
    tld,
    pathAndQuery,
    flags: indicators.map((i) => i.detail),
    riskScore: score,
    verdict,
    domainStructure,
    indicators,
    brandImpersonation,
    ssrfBlocked: ssrf.blocked,
    ssrfReason: ssrf.reason,
    threatIntelligence,
    redirectAnalysis,
    recommendations,
  };
}

/** Extracts and deduplicates up to 8 URLs from text and optional direct URL input. */
export function extractUrls(text: string, directUrl?: string): UrlInspection[] {
  const candidates = new Set<string>();
  if (directUrl && directUrl.trim()) {
    candidates.add(directUrl.trim());
  }

  const urlRegex =
    /(?:https?:\/\/|file:\/\/|javascript:|data:|www\.)[^\s<>"{}|\\^`[\]]+|(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|co|xyz|top|info|biz|online|site|shop|club|vip|click|link|icu|us|uk|ca|de|fr|au|ru|cn|tk|ml|ga|cf|test|invalid|local|internal)(?:\/[^\s<>"{}|\\^`[\]]*)?/gi;

  for (const match of text.matchAll(urlRegex)) {
    const value = match[0];
    const startIdx = match.index ?? 0;
    const hasExplicitPrefix = /^(?:https?:\/\/|file:\/\/|javascript:|data:|www\.)/i.test(
      value
    );
    // Avoid treating the domain portion of an email address (e.g. user@example.com) as a standalone URL.
    if (!hasExplicitPrefix && startIdx > 0 && text[startIdx - 1] === "@") {
      continue;
    }
    candidates.add(value);
    if (candidates.size >= 8) break;
  }

  const results: UrlInspection[] = [];
  const seenNormalized = new Set<string>();
  for (const candidate of candidates) {
    const inspected = inspectSingleUrl(candidate);
    if (inspected && !seenNormalized.has(inspected.normalizedUrl)) {
      seenNormalized.add(inspected.normalizedUrl);
      results.push(inspected);
    }
  }
  return results;
}

export interface HopFetchResult {
  statusCode: number;
  location?: string;
}

export type HopResolver = (
  targetUrl: string,
  resolvedIp: string
) => Promise<HopFetchResult>;

export interface EnrichmentOptions {
  enableNetwork?: boolean;
  timeoutMs?: number;
  maxRedirects?: number;
  dnsLookup?: (hostname: string) => Promise<string[]>;
  hopResolver?: HopResolver;
}

async function defaultDnsLookup(hostname: string): Promise<string[]> {
  if (net.isIP(hostname) !== 0) {
    return [hostname];
  }
  const records = await dns.lookup(hostname, { all: true });
  return records.map((r) => r.address);
}

/**
 * Performs a single IP-pinned HEAD request without following redirects or reading
 * the response body. Pins the TCP socket to `resolvedIp` while preserving `Host`
 * and TLS `servername` to defeat DNS-rebinding attacks.
 */
function defaultHopResolver(
  targetUrl: string,
  resolvedIp: string,
  timeoutMs = 3000
): Promise<HopFetchResult> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const isHttps = parsed.protocol === "https:";
    const mod = isHttps ? https : http;
    const req = mod.request(
      {
        host: resolvedIp,
        port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
        path: `${parsed.pathname}${parsed.search}` || "/",
        method: "HEAD",
        servername: isHttps ? parsed.hostname : undefined,
        headers: {
          Host: parsed.host,
          "User-Agent": "VerityCheck-URL-Inspector/1.0",
        },
        timeout: timeoutMs,
      },
      (res) => {
        const locationHeader = Array.isArray(res.headers.location)
          ? res.headers.location[0]
          : res.headers.location;
        const statusCode = res.statusCode ?? 0;
        res.destroy();
        resolve({ statusCode, location: locationHeader });
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error("Request timed out"));
    });
    req.on("error", reject);
    req.end();
  });
}

function inspectTlsCertificatePinned(
  hostname: string,
  resolvedIp: string,
  port: number,
  timeoutMs = 3000
): Promise<ThreatIntelligenceReport["certificate"]> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: resolvedIp,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          socket.destroy();
          if (!cert || Object.keys(cert).length === 0) {
            resolve({
              status: "Unknown",
              summary: "TLS handshake completed without peer certificate metadata.",
            });
            return;
          }
          const rawIssuer = cert.issuer?.O || cert.issuer?.CN;
          const issuer = Array.isArray(rawIssuer)
            ? rawIssuer.join(", ")
            : rawIssuer || "Unknown issuer";
          const sanCount = cert.subjectaltname
            ? cert.subjectaltname.split(",").length
            : undefined;
          resolve({
            status: "No Match Found",
            issuer,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            subjectAltNamesCount: sanCount,
            summary: `Certificate issued by ${issuer} (valid until ${cert.valid_to ?? "unknown"}).`,
          });
        } catch {
          socket.destroy();
          resolve({
            status: "Unavailable",
            summary: "Unable to parse TLS certificate metadata.",
          });
        }
      }
    );

    socket.on("timeout", () => {
      socket.destroy();
      resolve({
        status: "Unavailable",
        summary: "TLS certificate inspection timed out.",
      });
    });
    socket.on("error", () => {
      socket.destroy();
      resolve({
        status: "Unavailable",
        summary: "TLS certificate could not be retrieved.",
      });
    });
  });
}

async function inspectDnsRecords(
  hostname: string
): Promise<ThreatIntelligenceReport["dns"]> {
  if (net.isIP(hostname) !== 0) {
    return {
      status: "Not Verified",
      hasA: false,
      hasAAAA: false,
      hasMX: false,
      hasTXT: false,
      summary: "URL uses a raw IP address instead of a DNS domain.",
    };
  }
  try {
    const [a, aaaa, mx, txt] = await Promise.allSettled([
      dns.resolve4(hostname),
      dns.resolve6(hostname),
      dns.resolveMx(hostname),
      dns.resolveTxt(hostname),
    ]);
    const hasA = a.status === "fulfilled" && a.value.length > 0;
    const hasAAAA = aaaa.status === "fulfilled" && aaaa.value.length > 0;
    const hasMX = mx.status === "fulfilled" && mx.value.length > 0;
    const hasTXT = txt.status === "fulfilled" && txt.value.length > 0;

    const present = [
      hasA ? "A" : null,
      hasAAAA ? "AAAA" : null,
      hasMX ? "MX" : null,
      hasTXT ? "TXT" : null,
    ].filter(Boolean);

    return {
      status: present.length > 0 ? "No Match Found" : "Unknown",
      hasA,
      hasAAAA,
      hasMX,
      hasTXT,
      summary:
        present.length > 0
          ? `Observed DNS records: ${present.join(", ")}.`
          : "No standard DNS records observed or domain did not resolve.",
    };
  } catch {
    return {
      status: "Unavailable",
      hasA: false,
      hasAAAA: false,
      hasMX: false,
      hasTXT: false,
      summary: "DNS inspection unavailable or timed out.",
    };
  }
}

async function querySafeBrowsingOrWebRisk(
  targetUrl: string,
  timeoutMs = 3000
): Promise<ThreatIntelligenceReport["safeBrowsing"]> {
  const safeBrowsingKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  const webRiskKey = process.env.GOOGLE_WEB_RISK_API_KEY;

  if (!safeBrowsingKey && !webRiskKey) {
    return {
      provider: "Google Safe Browsing / Web Risk",
      status: "Not Verified",
      summary: "Reputation API key not configured on server.",
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    if (safeBrowsingKey) {
      const resp = await fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(safeBrowsingKey)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          signal: controller.signal,
          body: JSON.stringify({
            client: { clientId: "veritycheck", clientVersion: "1.0.0" },
            threatInfo: {
              threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
              platformTypes: ["ANY_PLATFORM"],
              threatEntryTypes: ["URL"],
              threatEntries: [{ url: targetUrl }],
            },
          }),
        }
      );

      if (resp.status === 429) {
        return {
          provider: "Google Safe Browsing",
          status: "Unavailable",
          summary: "Google Safe Browsing rate limit reached; status not verified.",
        };
      }
      if (!resp.ok) {
        return {
          provider: "Google Safe Browsing",
          status: "Unavailable",
          summary: `Google Safe Browsing returned HTTP ${resp.status}.`,
        };
      }
      const data = (await resp.json()) as { matches?: Array<{ threatType?: string }> };
      if (Array.isArray(data.matches) && data.matches.length > 0) {
        return {
          provider: "Google Safe Browsing",
          status: "Match Found",
          summary: `Flagged by Google Safe Browsing (${data.matches[0]?.threatType ?? "THREAT"}).`,
        };
      }
      return {
        provider: "Google Safe Browsing",
        status: "No Match Found",
        summary: "No Google Safe Browsing list match (does not guarantee safety).",
      };
    }

    const wrResp = await fetch(
      `https://webrisk.googleapis.com/v1/uris:search?threatTypes=MALWARE&threatTypes=SOCIAL_ENGINEERING&uri=${encodeURIComponent(targetUrl)}&key=${encodeURIComponent(webRiskKey ?? "")}`,
      { method: "GET", signal: controller.signal }
    );
    if (!wrResp.ok) {
      return {
        provider: "Google Web Risk",
        status: "Unavailable",
        summary: `Google Web Risk returned HTTP ${wrResp.status}.`,
      };
    }
    const wrData = (await wrResp.json()) as { threat?: { threatTypes?: string[] } };
    if (wrData.threat?.threatTypes?.length) {
      return {
        provider: "Google Web Risk",
        status: "Match Found",
        summary: `Flagged by Google Web Risk (${wrData.threat.threatTypes.join(", ")}).`,
      };
    }
    return {
      provider: "Google Web Risk",
      status: "No Match Found",
      summary: "No Google Web Risk match (does not guarantee safety).",
    };
  } catch {
    return {
      provider: safeBrowsingKey ? "Google Safe Browsing" : "Google Web Risk",
      status: "Unavailable",
      summary: "Threat reputation check timed out or failed.",
    };
  } finally {
    clearTimeout(timer);
  }
}

async function queryRdapRegistration(
  registeredDomain: string,
  timeoutMs = 3000
): Promise<ThreatIntelligenceReport["registration"]> {
  if (
    !registeredDomain ||
    net.isIP(stripIpv6Brackets(registeredDomain)) !== 0 ||
    registeredDomain.endsWith(".test") ||
    registeredDomain.endsWith(".invalid") ||
    registeredDomain.endsWith(".local") ||
    registeredDomain.endsWith(".internal") ||
    registeredDomain.endsWith(".localhost")
  ) {
    return {
      status: "Unknown",
      summary: "RDAP lookup skipped for IP or non-public/reserved domain.",
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let resp = await fetch(
      `https://rdap.org/domain/${encodeURIComponent(registeredDomain)}`,
      {
        method: "GET",
        redirect: "manual",
        headers: { Accept: "application/rdap+json, application/json" },
        signal: controller.signal,
      }
    );

    // Follow at most 1 verified HTTPS RDAP referral redirect after SSRF validation
    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get("location");
      if (loc) {
        const referral = new URL(loc, "https://rdap.org");
        const ssrf = evaluateSsrfSafety(referral);
        if (referral.protocol === "https:" && !ssrf.blocked) {
          resp = await fetch(referral.href, {
            method: "GET",
            redirect: "manual",
            headers: { Accept: "application/rdap+json, application/json" },
            signal: controller.signal,
          });
        } else {
          return {
            status: "Blocked (Unsafe Destination)",
            summary: "RDAP referral target blocked by SSRF safety policy.",
          };
        }
      }
    }

    if (!resp.ok) {
      return {
        status: "Unknown",
        summary: `RDAP registration details unavailable (HTTP ${resp.status}).`,
      };
    }
    const text = await resp.text();
    if (text.length > 128_000) {
      return {
        status: "Unavailable",
        summary: "RDAP response exceeded safe size cap.",
      };
    }
    const data = JSON.parse(text) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }>;
    };
    const createdAt = data.events?.find((e) => e.eventAction === "registration")?.eventDate;
    const expiresAt = data.events?.find((e) => e.eventAction === "expiration")?.eventDate;

    return {
      status: createdAt ? "No Match Found" : "Unknown",
      createdAt,
      expiresAt,
      summary: createdAt
        ? `Domain registered on ${createdAt.slice(0, 10)}${expiresAt ? ` (expires ${expiresAt.slice(0, 10)})` : ""}.`
        : "Registration timestamp not listed in RDAP response.",
    };
  } catch {
    return {
      status: "Unavailable",
      summary: "RDAP registration lookup timed out or was unreachable.",
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Safely follows redirects hop-by-hop with DNS resolution + private IP blocking
 * on every hop, preventing DNS rebinding and redirect-based SSRF.
 */
async function inspectRedirectsSafely(
  startUrl: string,
  dnsLookup: (hostname: string) => Promise<string[]>,
  hopResolver: HopResolver,
  maxRedirects = 4
): Promise<{
  redirectAnalysis: RedirectAnalysis;
  firstValidatedIp?: string;
  ssrfBlockedDuringChain: boolean;
  ssrfBlockReason?: string;
}> {
  const hops: RedirectHop[] = [];
  let currentUrl = startUrl;
  let firstValidatedIp: string | undefined;
  let ssrfBlockedDuringChain = false;
  let ssrfBlockReason: string | undefined;

  const initialDomain =
    parseDomain(new URL(startUrl).hostname, { allowPrivateDomains: true })?.domain ||
    new URL(startUrl).hostname;

  for (let hopNum = 1; hopNum <= maxRedirects + 1; hopNum++) {
    let parsed: URL;
    try {
      parsed = new URL(currentUrl);
    } catch {
      break;
    }

    const ssrf = evaluateSsrfSafety(parsed);
    if (ssrf.blocked) {
      ssrfBlockedDuringChain = true;
      ssrfBlockReason = ssrf.reason;
      hops.push({
        hop: hopNum,
        url: currentUrl,
        hostname: parsed.hostname,
        registeredDomain: parsed.hostname,
        blockedReason: ssrf.reason,
      });
      return {
        redirectAnalysis: {
          status: "Blocked (SSRF Protection)",
          hops,
          crossDomainRedirect: hops.some((h) => h.registeredDomain !== initialDomain),
          summary: ssrf.reason ?? "Redirect target blocked by SSRF protection.",
        },
        firstValidatedIp,
        ssrfBlockedDuringChain,
        ssrfBlockReason,
      };
    }

    let resolvedIps: string[];
    try {
      resolvedIps = await dnsLookup(parsed.hostname);
    } catch {
      return {
        redirectAnalysis: {
          status: hops.length > 0 ? "Completed" : "Unavailable",
          hops,
          finalUrl: hops[hops.length - 1]?.url,
          finalRegisteredDomain: hops[hops.length - 1]?.registeredDomain,
          crossDomainRedirect: hops.some((h) => h.registeredDomain !== initialDomain),
          summary:
            hops.length > 0
              ? `Followed ${hops.length} hop(s); next host could not be resolved.`
              : "Could not resolve hostname via DNS.",
        },
        firstValidatedIp,
        ssrfBlockedDuringChain,
      };
    }

    if (resolvedIps.length === 0 || resolvedIps.some((ip) => !isPublicIpAddress(ip))) {
      const reason = `DNS resolution returned non-public or blocked IP (${resolvedIps.join(", ") || "none"})`;
      ssrfBlockedDuringChain = true;
      ssrfBlockReason = reason;
      hops.push({
        hop: hopNum,
        url: currentUrl,
        hostname: parsed.hostname,
        registeredDomain: parsed.hostname,
        blockedReason: reason,
      });
      return {
        redirectAnalysis: {
          status: "Blocked (SSRF Protection)",
          hops,
          crossDomainRedirect: hops.some((h) => h.registeredDomain !== initialDomain),
          summary: reason,
        },
        firstValidatedIp,
        ssrfBlockedDuringChain,
        ssrfBlockReason,
      };
    }

    const chosenIp = resolvedIps[0];
    if (!firstValidatedIp) firstValidatedIp = chosenIp;

    const regDom =
      parseDomain(parsed.hostname, { allowPrivateDomains: true })?.domain ||
      parsed.hostname;

    let hopResult: HopFetchResult;
    try {
      hopResult = await hopResolver(currentUrl, chosenIp);
    } catch {
      return {
        redirectAnalysis: {
          status: "Timeout",
          hops,
          crossDomainRedirect: hops.some((h) => h.registeredDomain !== initialDomain),
          summary: "Redirect inspection timed out or connection was refused.",
        },
        firstValidatedIp,
        ssrfBlockedDuringChain,
      };
    }

    hops.push({
      hop: hopNum,
      url: currentUrl,
      hostname: parsed.hostname,
      registeredDomain: regDom,
      statusCode: hopResult.statusCode,
    });

    const isRedirect =
      hopResult.statusCode >= 300 &&
      hopResult.statusCode < 400 &&
      Boolean(hopResult.location);

    if (!isRedirect || !hopResult.location) {
      break;
    }

    let nextUrl: string;
    try {
      nextUrl = new URL(hopResult.location, currentUrl).href;
    } catch {
      break;
    }
    currentUrl = nextUrl;
  }

  const finalHop = hops[hops.length - 1];
  const crossDomainRedirect = hops.some(
    (h) => h.registeredDomain && h.registeredDomain !== initialDomain
  );

  return {
    redirectAnalysis: {
      status: "Completed",
      hops,
      finalUrl: finalHop?.url,
      finalRegisteredDomain: finalHop?.registeredDomain,
      crossDomainRedirect,
      summary:
        hops.length > 1
          ? `Followed ${hops.length - 1} redirect(s) ending at ${finalHop?.registeredDomain ?? "unknown"}${crossDomainRedirect ? " (cross-domain redirect)" : ""}.`
          : "No HTTP redirects observed on HEAD probe.",
    },
    firstValidatedIp,
    ssrfBlockedDuringChain,
  };
}

/**
 * Enriches a passive UrlInspection with isolated, SSRF-protected server-side
 * checks (redirect chain, DNS, optional Safe Browsing/Web Risk, RDAP, TLS metadata).
 */
export async function enrichUrlWithThreatIntelligence(
  inspection: UrlInspection,
  options: EnrichmentOptions = {}
): Promise<UrlInspection> {
  if (inspection.ssrfBlocked || options.enableNetwork === false) {
    return inspection;
  }

  const timeoutMs = options.timeoutMs ?? 3000;
  const dnsLookup = options.dnsLookup ?? defaultDnsLookup;
  const isMockedHopTest = Boolean(options.hopResolver);
  const hopResolver =
    options.hopResolver ??
    ((u: string, ip: string) => defaultHopResolver(u, ip, timeoutMs));

  const [redirectOutcome, safeBrowsing, dnsInfo, registration] = await Promise.all([
    inspectRedirectsSafely(
      inspection.normalizedUrl,
      dnsLookup,
      hopResolver,
      options.maxRedirects ?? 4
    ),
    isMockedHopTest
      ? Promise.resolve({
          provider: "Google Safe Browsing / Web Risk",
          status: "Not Verified" as ThreatProviderStatus,
          summary: "Skipped live reputation lookup during isolated redirect test.",
        })
      : querySafeBrowsingOrWebRisk(inspection.normalizedUrl, timeoutMs),
    isMockedHopTest
      ? Promise.resolve({
          status: "Not Verified" as ThreatProviderStatus,
          hasA: false,
          hasAAAA: false,
          hasMX: false,
          hasTXT: false,
          summary: "Skipped live DNS query during isolated redirect test.",
        })
      : inspectDnsRecords(inspection.hostname),
    isMockedHopTest
      ? Promise.resolve({
          status: "Not Verified" as ThreatProviderStatus,
          summary: "Skipped live RDAP query during isolated redirect test.",
        })
      : queryRdapRegistration(inspection.registeredDomain, timeoutMs),
  ]);

  let certificate: ThreatIntelligenceReport["certificate"] = {
    status: "Not Verified",
    summary: "TLS check applies to HTTPS destinations only.",
  };

  if (
    !isMockedHopTest &&
    inspection.protocol === "https" &&
    !redirectOutcome.ssrfBlockedDuringChain &&
    redirectOutcome.firstValidatedIp
  ) {
    const port = inspection.domainStructure?.port
      ? Number(inspection.domainStructure.port)
      : 443;
    certificate = await inspectTlsCertificatePinned(
      inspection.hostname,
      redirectOutcome.firstValidatedIp,
      port,
      timeoutMs
    );
  } else if (redirectOutcome.ssrfBlockedDuringChain) {
    certificate = {
      status: "Blocked (Unsafe Destination)",
      summary: "TLS inspection aborted because destination or redirect resolved to a blocked IP.",
    };
  }

  const indicators = [...(inspection.indicators ?? [])];
  if (redirectOutcome.ssrfBlockedDuringChain) {
    indicators.push({
      code: "REDIRECT_SSRF_BLOCKED",
      label: "Redirect or DNS resolved to internal/unsafe IP",
      severity: "High",
      detail:
        redirectOutcome.ssrfBlockReason ??
        "Blocked redirect or DNS resolution to a non-public IP address.",
    });
  } else if (redirectOutcome.redirectAnalysis.crossDomainRedirect) {
    indicators.push({
      code: "CROSS_DOMAIN_REDIRECT",
      label: "Cross-domain redirect chain",
      severity: "Medium",
      detail: `Redirects to a different registered domain (${redirectOutcome.redirectAnalysis.finalRegisteredDomain ?? "unknown"}).`,
    });
  }

  if (safeBrowsing.status === "Match Found") {
    indicators.push({
      code: "SAFE_BROWSING_MATCH",
      label: "Flagged by threat reputation feed",
      severity: "High",
      detail: safeBrowsing.summary,
    });
  }

  const localFeed = inspection.threatIntelligence?.localFeed ?? {
    provider: "ScamShield Fixture Feed",
    status: "No Match Found" as ThreatProviderStatus,
    summary: "No local malicious-fixture match.",
  };

  const overallStatus: ThreatIntelligenceReport["overallStatus"] =
    safeBrowsing.status === "Match Found" || localFeed.status === "Match Found"
      ? "Malicious"
      : redirectOutcome.ssrfBlockedDuringChain ||
          indicators.some((i) => i.severity === "High")
        ? "Suspicious"
        : safeBrowsing.status === "Not Verified" && dnsInfo.status === "Unknown"
          ? "Unknown"
          : "Unverified";

  const threatIntelligence: ThreatIntelligenceReport = {
    overallStatus,
    safeBrowsing,
    dns: dnsInfo,
    registration,
    certificate,
    localFeed,
  };

  const brandImpersonation = inspection.brandImpersonation ?? {
    detected: false,
    suspectedBrands: [],
    reason: "",
  };

  const ssrfBlocked = Boolean(
    inspection.ssrfBlocked || redirectOutcome.ssrfBlockedDuringChain
  );

  const { score, verdict, recommendations } = scoreInspection(
    indicators,
    ssrfBlocked,
    brandImpersonation,
    threatIntelligence,
    redirectOutcome.redirectAnalysis
  );

  return {
    ...inspection,
    flags: indicators.map((i) => i.detail),
    riskScore: score,
    verdict,
    indicators,
    ssrfBlocked,
    ssrfReason: redirectOutcome.ssrfBlockReason ?? inspection.ssrfReason,
    threatIntelligence,
    redirectAnalysis: redirectOutcome.redirectAnalysis,
    recommendations,
  };
}

/** Shapes a UrlInspection into the structured Website Intelligence report contract. */
export function buildWebsiteIntelligenceReport(inspection: UrlInspection) {
  return {
    url: inspection.normalizedUrl,
    domain: inspection.registeredDomain,
    riskScore: inspection.riskScore ?? 0,
    verdict: inspection.verdict ?? "Low Risk",
    domainStructure: inspection.domainStructure ?? null,
    threatIntelligence: inspection.threatIntelligence ?? null,
    redirectAnalysis: inspection.redirectAnalysis ?? null,
    brandImpersonation: inspection.brandImpersonation ?? null,
    indicators: inspection.indicators ?? [],
    recommendations: inspection.recommendations ?? [],
    inspection,
  };
}
