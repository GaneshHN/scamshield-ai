/**
 * Unit tests for Feature 02: Website Intelligence, Public Suffix List parsing,
 * brand impersonation / Punycode detection, SSRF / DNS-rebinding defenses,
 * and safe redirect chain analysis using non-network test fixtures.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  buildWebsiteIntelligenceReport,
  enrichUrlWithThreatIntelligence,
  extractUrls,
  inspectSingleUrl,
  isPublicIpAddress,
} from "../server/urlIntelligence.ts";

test("PSL-aware domain parsing distinguishes .com, .co.uk, .co.in, and subdomain spoofing", () => {
  const com = inspectSingleUrl("https://example.com/home");
  assert.equal(com?.registeredDomain, "example.com");
  assert.equal(com?.subdomain, "");
  assert.equal(com?.domainStructure?.publicSuffix, "com");

  const coUk = inspectSingleUrl("https://example.co.uk/billing");
  assert.equal(coUk?.registeredDomain, "example.co.uk");
  assert.equal(coUk?.subdomain, "");
  assert.equal(coUk?.domainStructure?.publicSuffix, "co.uk");

  const coIn = inspectSingleUrl("https://bank.example.co.in/portal");
  assert.equal(coIn?.registeredDomain, "example.co.in");
  assert.equal(coIn?.subdomain, "bank");
  assert.equal(coIn?.domainStructure?.publicSuffix, "co.in");

  const spoof = inspectSingleUrl("https://login.example.com.evil.test/signin");
  assert.equal(spoof?.registeredDomain, "evil.test");
  assert.equal(spoof?.subdomain, "login.example.com");
  assert.equal(spoof?.domainStructure?.publicSuffix, "test");
  assert.ok((spoof?.domainStructure?.subdomainDepth ?? 0) >= 3);
});

test("Normal HTTPS website has low syntax risk and unverified (not 'Safe') threat intel", () => {
  const result = inspectSingleUrl("https://store.example.com/seasonal-sale");
  assert.ok(result);
  assert.equal(result.protocol, "https");
  assert.equal(result.registeredDomain, "example.com");
  assert.equal(result.indicators?.length, 0);
  assert.equal(result.threatIntelligence?.overallStatus, "Unverified");
  assert.equal(result.threatIntelligence?.safeBrowsing.status, "Not Verified");

  const report = buildWebsiteIntelligenceReport(result);
  assert.equal(report.domain, "example.com");
  assert.equal(report.riskScore, 0);
});

test("Unencrypted HTTP website flags UNENCRYPTED_HTTP", () => {
  const result = inspectSingleUrl("http://example.com/login");
  assert.ok(result);
  assert.equal(result.protocol, "http");
  assert.ok(result.indicators?.some((i) => i.code === "UNENCRYPTED_HTTP"));
});

test("URL shortener flags destination obscurity and adds guidance", () => {
  const result = inspectSingleUrl("https://bit.ly/3xDemoLink");
  assert.ok(result);
  assert.equal(result.registeredDomain, "bit.ly");
  assert.ok(result.indicators?.some((i) => i.code === "URL_SHORTENER"));
  assert.ok(
    result.recommendations?.some((r) => r.toLowerCase().includes("shortened"))
  );
});

test("Punycode and IDN homograph domains are detected and decoded", () => {
  const result = inspectSingleUrl("https://xn--pple-43d.com/signin");
  assert.ok(result);
  assert.equal(result.domainStructure?.isPunycode, true);
  assert.ok(result.domainStructure?.unicodeHostname);
  assert.ok(result.indicators?.some((i) => i.code === "PUNYCODE_IDN"));
});

test("Brand impersonation detects subdomain spoofing, domain embedding, and typosquatting", () => {
  const subSpoof = inspectSingleUrl("https://login.apple.com.evil.test/signin");
  assert.equal(subSpoof?.brandImpersonation?.detected, true);
  assert.ok(subSpoof?.brandImpersonation?.suspectedBrands.includes("Apple"));
  assert.notEqual(subSpoof?.registeredDomain, "apple.com");
  assert.ok((subSpoof?.riskScore ?? 0) >= 70);

  const labelEmbed = inspectSingleUrl("https://paypal-verify-support.xyz/login");
  assert.equal(labelEmbed?.brandImpersonation?.detected, true);
  assert.ok(labelEmbed?.brandImpersonation?.suspectedBrands.includes("PayPal"));
  assert.ok(labelEmbed?.indicators?.some((i) => i.code === "HIGH_ABUSE_TLD"));

  const typo = inspectSingleUrl("https://paypa1.com/auth");
  assert.equal(typo?.brandImpersonation?.detected, true);
  assert.ok(typo?.brandImpersonation?.suspectedBrands.includes("PayPal"));

  // Official domain must not be flagged as impersonating itself
  const legitApple = inspectSingleUrl("https://appleid.apple.com/account");
  assert.equal(legitApple?.brandImpersonation?.detected, false);
});

test("IP-based URLs and userinfo '@' obfuscation are flagged", () => {
  const ipUrl = inspectSingleUrl("http://198.51.100.42:8443/login");
  assert.ok(ipUrl);
  assert.equal(ipUrl.domainStructure?.isIpAddress, true);
  assert.ok(ipUrl.indicators?.some((i) => i.code === "RAW_IP_HOST"));
  assert.ok(ipUrl.indicators?.some((i) => i.code === "UNUSUAL_PORT"));
  // 198.51.100.0/24 is TEST-NET-2 documentation range -> blocked by SSRF guard
  assert.equal(ipUrl.ssrfBlocked, true);

  const atUrl = inspectSingleUrl("https://apple.com@evil.xyz/signin");
  assert.ok(atUrl);
  assert.equal(atUrl.registeredDomain, "evil.xyz");
  assert.ok(atUrl.indicators?.some((i) => i.code === "USERINFO_AT_OBFUSCATION"));
});

test("Excessive subdomains and malicious URL test fixtures trigger High Risk", () => {
  const multiSub = inspectSingleUrl(
    "https://secure.account.update.example.co.uk/verify"
  );
  assert.ok(multiSub);
  assert.equal(multiSub.registeredDomain, "example.co.uk");
  assert.equal(multiSub.domainStructure?.subdomainDepth, 3);
  assert.ok(multiSub.indicators?.some((i) => i.code === "EXCESSIVE_SUBDOMAINS"));

  const fixture = inspectSingleUrl(
    "https://phish-demo.invalid/login?redirect=http://evil.test"
  );
  assert.ok(fixture);
  assert.equal(fixture.verdict, "High Risk");
  assert.equal(fixture.threatIntelligence?.localFeed.status, "Match Found");
  assert.equal(fixture.threatIntelligence?.overallStatus, "Malicious");
  assert.ok(fixture.indicators?.some((i) => i.code === "OPEN_REDIRECT_PARAM"));
});

test("SSRF guard blocks localhost, private IPv4/IPv6, link-local metadata, and non-HTTP schemes", async () => {
  const blockedTargets = [
    "http://localhost:3000/admin",
    "http://localhost./admin",
    "http://metadata.google.internal./computeMetadata/v1/",
    "http://127.0.0.1/secret",
    "http://10.0.0.1/router",
    "http://172.16.5.4/internal",
    "http://192.168.1.10/login",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "file:///etc/passwd",
    "javascript:alert(1)",
  ];

  let networkCalled = false;
  for (const target of blockedTargets) {
    const passive = inspectSingleUrl(target);
    assert.ok(passive, `Expected parseable/blockable inspection for ${target}`);
    assert.equal(passive.ssrfBlocked, true, `Expected SSRF block for ${target}`);

    const enriched = await enrichUrlWithThreatIntelligence(passive, {
      dnsLookup: async () => {
        networkCalled = true;
        return ["93.184.216.34"];
      },
      hopResolver: async () => {
        networkCalled = true;
        return { statusCode: 200 };
      },
    });
    assert.equal(enriched.ssrfBlocked, true);
    assert.equal(
      enriched.redirectAnalysis?.status,
      "Blocked (SSRF Protection)"
    );
  }
  assert.equal(networkCalled, false);
  assert.equal(isPublicIpAddress("93.184.216.34"), true);
  assert.equal(isPublicIpAddress("169.254.169.254"), false);
  assert.equal(isPublicIpAddress("::ffff:10.0.0.1"), false);
});

test("Redirect chain analysis tracks cross-domain hops and blocks redirect-based SSRF / DNS rebinding", async () => {
  // 1. Cross-domain redirect chain (safe mocked public IPs)
  const shortener = inspectSingleUrl("https://bit.ly/3xDemoLink");
  assert.ok(shortener);

  const enrichedCross = await enrichUrlWithThreatIntelligence(shortener, {
    dnsLookup: async () => ["93.184.216.34"],
    hopResolver: async (url) => {
      if (url.includes("bit.ly")) {
        return { statusCode: 302, location: "https://landing.evil.test/login" };
      }
      return { statusCode: 200 };
    },
  });

  assert.equal(enrichedCross.redirectAnalysis?.status, "Completed");
  assert.equal(enrichedCross.redirectAnalysis?.hops.length, 2);
  assert.equal(enrichedCross.redirectAnalysis?.crossDomainRedirect, true);
  assert.equal(enrichedCross.redirectAnalysis?.finalRegisteredDomain, "evil.test");
  assert.ok(
    enrichedCross.indicators?.some((i) => i.code === "CROSS_DOMAIN_REDIRECT")
  );

  // 2. Redirect-based SSRF: redirect target points to cloud metadata IP
  const ssrfRedirectStart = inspectSingleUrl("https://redirect-demo.example/go");
  assert.ok(ssrfRedirectStart);

  const enrichedSsrfHop = await enrichUrlWithThreatIntelligence(
    ssrfRedirectStart,
    {
      dnsLookup: async () => ["93.184.216.34"],
      hopResolver: async (url) => {
        if (url.includes("redirect-demo.example")) {
          return {
            statusCode: 302,
            location: "http://169.254.169.254/latest/meta-data/",
          };
        }
        return { statusCode: 200 };
      },
    }
  );

  assert.equal(enrichedSsrfHop.ssrfBlocked, true);
  assert.equal(
    enrichedSsrfHop.redirectAnalysis?.status,
    "Blocked (SSRF Protection)"
  );
  assert.ok(
    enrichedSsrfHop.indicators?.some((i) => i.code === "REDIRECT_SSRF_BLOCKED")
  );

  // 3. DNS rebinding simulation: public-looking domain resolves to 127.0.0.1
  const rebindStart = inspectSingleUrl("https://rebind-test.example/login");
  assert.ok(rebindStart);
  let hopFetched = false;
  const enrichedRebind = await enrichUrlWithThreatIntelligence(rebindStart, {
    dnsLookup: async () => ["127.0.0.1"],
    hopResolver: async () => {
      hopFetched = true;
      return { statusCode: 200 };
    },
  });

  assert.equal(hopFetched, false);
  assert.equal(enrichedRebind.ssrfBlocked, true);
  assert.equal(
    enrichedRebind.redirectAnalysis?.status,
    "Blocked (SSRF Protection)"
  );
});

test("extractUrls does not misparse email addresses as standalone URLs", () => {
  const urls = extractUrls(
    "From: no-reply@accounts.google.com — Visit https://store.example.com/sale for info."
  );
  assert.equal(urls.length, 1);
  assert.equal(urls[0].registeredDomain, "example.com");
});
