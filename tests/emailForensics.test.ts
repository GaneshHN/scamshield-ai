/**
 * Unit tests for Feature 04: Advanced Email Forensics & Header Analyzer.
 * Covers legitimate business emails, display-name/Punycode spoofing, mismatched
 * Reply-To addresses, missing vs. failed authentication headers, raw email source
 * parsing, and metadata-only attachment safety warnings.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  AUTH_CAVEAT_NOTE,
  analyzeEmailForensics,
  inspectAttachmentMetadata,
} from "../server/emailForensics.ts";
import {
  inspectSenderInfo,
  validateAndCalibrateAnalysis,
} from "../server/analysisEngine.ts";

test("Legitimate business email parses Pass SPF/DKIM/DMARC, caveat note, and stays Safe", () => {
  const rawEmailSource = [
    "From: Acme Billing <billing@acme-corp.example>",
    "Reply-To: support@acme-corp.example",
    "Return-Path: <bounces@acme-corp.example>",
    "Message-ID: <inv-2026-104@acme-corp.example>",
    "Subject: Monthly SaaS Receipt #104",
    "Authentication-Results: mx.google.com; dkim=pass header.i=@acme-corp.example; spf=pass smtp.mailfrom=acme-corp.example; dmarc=pass (p=REJECT)",
    "Received: from mail.acme-corp.example (203.0.113.10) by mx.google.com; Sun, 06 Dec 2026 11:00:00 +0530",
    "",
    "Hello, your monthly receipt is attached. No action is needed.",
  ].join("\n");

  const { report, effectiveSubject, effectiveBody } = analyzeEmailForensics({
    emailMeta: {
      rawEmailSource,
      attachments: [
        { filename: "receipt-dec.pdf", mimeType: "application/pdf", sizeBytes: 48200 },
      ],
    },
  });

  assert.equal(report.parsedFromRawSource, true);
  assert.equal(effectiveSubject, "Monthly SaaS Receipt #104");
  assert.match(effectiveBody, /monthly receipt is attached/i);
  assert.equal(report.senderIdentity.senderDomain, "acme-corp.example");
  assert.equal(report.senderIdentity.replyToMismatch, false);
  assert.equal(report.authentication.receivedHopCount, 1);
  assert.deepEqual(
    report.authentication.results.map((r) => r.status),
    ["Pass", "Pass", "Pass"]
  );
  assert.equal(report.authentication.caveatNote, AUTH_CAVEAT_NOTE);
  assert.equal(report.attachments[0].riskLevel, "Low");

  const calibrated = validateAndCalibrateAnalysis(
    {
      verdict: "Safe",
      riskScore: 8,
      scamCategory: "Legitimate Communication",
      impersonatedEntity: "None detected",
      summary: "Normal authenticated billing receipt.",
      redFlags: [],
      safetySignals: ["SPF, DKIM, and DMARC passed for acme-corp.example"],
      actionSteps: [],
      verificationChecklist: [],
      safeReplyDraft: "",
    },
    {
      content: effectiveBody,
      senderInfo: report.senderIdentity.senderAddress,
      subject: effectiveSubject,
      hasScreenshot: false,
      urlInspections: [],
      senderInspection: inspectSenderInfo(report.senderIdentity.senderAddress, effectiveSubject),
      emailForensics: report,
    }
  );
  assert.equal(calibrated.verdict, "Safe");
});

test("Display-name spoofing, free-webmail impersonation, and Punycode sender domains are flagged", () => {
  const spoofed = analyzeEmailForensics({
    senderInfo: '"PayPal Security Team" <paypal-verify-alert@gmail.com>',
    subject: "Account Limitation Notice",
    content: "Confirm your login details immediately.",
  });

  assert.equal(spoofed.report.senderIdentity.displayNameImpersonation, true);
  assert.ok(
    spoofed.report.senderIdentity.domainIssues.some((d) =>
      d.includes("free webmail provider")
    )
  );

  const punycodeSender = analyzeEmailForensics({
    emailMeta: {
      displayName: "Apple Support",
      senderAddress: "support@xn--pple-43d.com",
    },
    subject: "Apple ID Locked",
    content: "Verify your Apple ID.",
  });
  assert.equal(punycodeSender.report.senderIdentity.displayNameImpersonation, true);
  assert.ok(
    punycodeSender.report.senderIdentity.domainIssues.some((d) =>
      d.includes("Punycode")
    )
  );
});

test("Mismatched Reply-To is flagged clearly without forcing High Risk on mismatch alone", () => {
  const result = analyzeEmailForensics({
    senderInfo: "Partner Updates <updates@vendor.example>",
    subject: "Quarterly Webinar Invitation",
    content: "Join our optional webinar next Thursday at 3 PM.",
    emailMeta: {
      replyToAddress: "events@mailer-agency.example",
    },
  });

  assert.equal(result.report.senderIdentity.replyToMismatch, true);
  assert.equal(result.report.senderIdentity.replyToDomain, "mailer-agency.example");
  assert.ok(
    result.report.headerFlags.some((f) => f.includes("Reply-To domain"))
  );
  assert.match(
    result.report.senderIdentity.summary,
    /mismatch alone is not proof of fraud/i
  );

  // Mismatch alone with zero red flags/auth failures must not be forced High Risk
  const calibrated = validateAndCalibrateAnalysis(
    {
      verdict: "Low Risk",
      riskScore: 22,
      scamCategory: "Legitimate Communication",
      impersonatedEntity: "None detected",
      summary: "Normal webinar invite using an external event reply address.",
      redFlags: [],
      safetySignals: ["No urgency, credential, or payment request"],
      actionSteps: [],
      verificationChecklist: [],
      safeReplyDraft: "",
    },
    {
      content: result.effectiveBody,
      senderInfo: result.effectiveSenderInfo,
      subject: result.effectiveSubject,
      hasScreenshot: false,
      urlInspections: [],
      senderInspection: inspectSenderInfo(result.effectiveSenderInfo),
      emailForensics: result.report,
    }
  );
  assert.notEqual(calibrated.verdict, "High Risk");
});

test("Missing authentication headers report 'Not Provided' (and DKIM without verify reports 'Unknown')", () => {
  const noHeaders = analyzeEmailForensics({
    senderInfo: "hr@company.example",
    content: "Please review the attached policy update.",
  });
  assert.deepEqual(
    noHeaders.report.authentication.results.map((r) => r.status),
    ["Not Provided", "Not Provided", "Not Provided"]
  );

  const dkimSigOnly = analyzeEmailForensics({
    emailMeta: {
      rawHeaders: [
        "From: Billing <billing@company.example>",
        "DKIM-Signature: v=1; a=rsa-sha256; d=company.example; s=selector1;",
      ].join("\n"),
    },
    content: "Invoice attached.",
  });
  const dkim = dkimSigOnly.report.authentication.results.find(
    (r) => r.mechanism === "DKIM"
  );
  assert.equal(dkim?.status, "Unknown");
});

test("Failed authentication headers (SPF/DKIM/DMARC fail) and multi-line folded headers are caught", () => {
  const rawHeaders = [
    "From: Chase Fraud Desk <alert@chase-security.example>",
    "Return-Path: <bounce@evil-relay.xyz>",
    "Authentication-Results: mx.example.net;",
    "  spf=fail (sender IP not permitted);",
    "  dkim=fail (signature verification failed);",
    "  dmarc=fail (p=REJECT)",
    "Received: from relay1.evil-relay.xyz by mx.example.net",
    "Received: from unknown.host by relay1.evil-relay.xyz",
  ].join("\n");

  const { report } = analyzeEmailForensics({
    emailMeta: { rawHeaders },
    subject: "Urgent Account Suspension",
    content: "Verify your password now.",
  });

  assert.equal(report.authentication.receivedHopCount, 2);
  assert.deepEqual(
    report.authentication.results.map((r) => r.status),
    ["Fail", "Fail", "Fail"]
  );
  assert.ok(
    report.headerFlags.some((f) => f.includes("Return-Path domain"))
  );
  assert.ok(report.headerFlags.some((f) => f.includes("Missing")) || !report.authentication.messageId);

  const calibrated = validateAndCalibrateAnalysis(
    {
      verdict: "Low Risk", // Even if LLM under-scored, auth failure + High flag raises verdict
      riskScore: 20,
      scamCategory: "Bank & Payment Impersonation",
      impersonatedEntity: "Chase",
      summary: "Failed SPF, DKIM, and DMARC with credential demand.",
      redFlags: [
        {
          title: "Credential request",
          category: "Urgency & Pressure",
          severity: "High",
          tactic: "Fear & Intimidation",
          excerpt: "Verify your password now",
          explanation: "Banks do not ask for passwords via email.",
        },
      ],
      safetySignals: [],
      actionSteps: [],
      verificationChecklist: [],
      safeReplyDraft: "",
    },
    {
      content: "Verify your password now.",
      senderInfo: "alert@chase-security.example",
      subject: "Urgent Account Suspension",
      hasScreenshot: false,
      urlInspections: [],
      senderInspection: inspectSenderInfo("alert@chase-security.example"),
      emailForensics: report,
    }
  );
  assert.equal(calibrated.verdict, "High Risk");
});

test("Attachment metadata inspection flags double extensions, executables, and MIME mismatches without claiming malware", () => {
  const warnings = inspectAttachmentMetadata([
    {
      filename: "invoice_2026.pdf.exe",
      mimeType: "application/x-msdownload",
      sizeBytes: 245760,
    },
    {
      filename: "statement.pdf",
      mimeType: "text/html",
      sizeBytes: 1200,
    },
    {
      filename: "login_form.html",
      mimeType: "text/html",
      sizeBytes: 980,
    },
  ]);

  assert.equal(warnings[0].riskLevel, "High");
  assert.ok(warnings[0].warnings.some((w) => w.includes("Double-extension")));
  assert.ok(warnings[0].warnings.some((w) => w.includes("executable")));

  assert.equal(warnings[1].riskLevel, "Medium");
  assert.ok(warnings[1].warnings.some((w) => w.includes("MIME type")));

  assert.equal(warnings[2].riskLevel, "Medium");
  assert.ok(warnings[2].warnings.some((w) => w.includes("< 2 KB")));
});
