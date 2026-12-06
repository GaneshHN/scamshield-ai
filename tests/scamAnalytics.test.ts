/**
 * Unit tests for Feature 06: Scam Intelligence & Security Analytics Dashboard.
 * Covers empty history, single record, multiple records across verdicts and channels,
 * time/category/risk filtering, completed safety actions, and privacy-safe CSV export.
 */
import test from "node:test";
import assert from "node:assert/strict";
import type { AnalysisRecord } from "../src/types.ts";
import {
  buildAnalyticsSummaryCsv,
  computeScamAnalytics,
  normalizeScamCategoryLabel,
} from "../src/utils/scamAnalytics.ts";

function makeRecord(overrides: Partial<AnalysisRecord> & {
  id: string;
  verdict: AnalysisRecord["analysis"]["verdict"];
  riskScore: number;
  scamCategory: string;
}): AnalysisRecord {
  return {
    id: overrides.id,
    channel: overrides.channel ?? "message",
    content: overrides.content ?? "SECRET_PRIVATE_MESSAGE_BODY_DO_NOT_EXPORT",
    senderInfo: overrides.senderInfo ?? "private.sender@example.com",
    subject: overrides.subject ?? "Private Subject",
    analyzedAt: overrides.analyzedAt ?? "2026-12-05T10:00:00.000Z",
    urlInspections: overrides.urlInspections ?? [],
    analysis: overrides.analysis ?? {
      verdict: overrides.verdict,
      riskScore: overrides.riskScore,
      scamCategory: overrides.scamCategory,
      impersonatedEntity: "Chase",
      summary: "Test summary",
      redFlags: [
        {
          title: "Urgency",
          category: "Urgency & Pressure",
          severity: "High",
          excerpt: "act now",
          explanation: "Pressures fast action",
        },
      ],
      safetySignals: [],
      actionSteps: [
        { priority: "Immediate", action: "Do not click", detail: "Verify directly" },
        { priority: "Recommended", action: "Delete message", detail: "Block sender" },
      ],
      verificationChecklist: [],
      safeReplyDraft: "",
    },
  };
}

const FIXED_NOW = new Date("2026-12-06T12:00:00.000Z");

test("1. Empty history returns safe zeroed metrics and empty trends", () => {
  const summary = computeScamAnalytics(
    [],
    { timeRange: "all", category: "all", riskLevel: "all" },
    {},
    FIXED_NOW
  );

  assert.equal(summary.totalAnalyses, 0);
  assert.equal(summary.highRiskCount, 0);
  assert.equal(summary.suspiciousCount, 0);
  assert.equal(summary.lowRiskCount, 0);
  assert.equal(summary.safeCount, 0);
  assert.equal(summary.averageRiskScore, 0);
  assert.equal(summary.topCategory, "None yet");
  assert.equal(summary.mostAnalyzedChannel, "None yet");
  assert.equal(summary.dailyTrend.length, 0);
  assert.equal(summary.recentHighRiskFindings.length, 0);
});

test("2. Single record computes exact counts, channel, and completed action progress", () => {
  const rec = makeRecord({
    id: "rec-1",
    channel: "email",
    verdict: "High Risk",
    riskScore: 90,
    scamCategory: "Bank & Payment Impersonation",
    analyzedAt: "2026-12-05T14:00:00.000Z",
  });

  const summary = computeScamAnalytics(
    [rec],
    { timeRange: "all", category: "all", riskLevel: "all" },
    { "rec-1-0": true },
    FIXED_NOW
  );

  assert.equal(summary.totalAnalyses, 1);
  assert.equal(summary.highRiskCount, 1);
  assert.equal(summary.averageRiskScore, 90);
  assert.equal(summary.topCategory, "Banking Phishing");
  assert.equal(summary.mostAnalyzedChannel, "Emails");
  assert.equal(summary.completedActionsCount, 1);
  assert.equal(summary.totalActionsCount, 2);
  assert.equal(summary.recentHighRiskFindings.length, 1);
});

test("3. Multiple records across verdicts and channels aggregate accurately", () => {
  const records: AnalysisRecord[] = [
    makeRecord({
      id: "r1",
      channel: "message",
      verdict: "High Risk",
      riskScore: 88,
      scamCategory: "Bank & Payment Impersonation",
      analyzedAt: "2026-12-05T10:00:00.000Z",
    }),
    makeRecord({
      id: "r2",
      channel: "email",
      verdict: "Suspicious",
      riskScore: 54,
      scamCategory: "Fake Job & Recruitment Offers",
      analyzedAt: "2026-12-05T15:00:00.000Z",
    }),
    makeRecord({
      id: "r3",
      channel: "url",
      verdict: "Low Risk",
      riskScore: 24,
      scamCategory: "Social Engineering & Impersonation",
      analyzedAt: "2026-12-02T09:00:00.000Z",
    }),
    makeRecord({
      id: "r4",
      channel: "email",
      verdict: "Safe",
      riskScore: 6,
      scamCategory: "Legitimate Communication",
      analyzedAt: "2026-11-20T09:00:00.000Z",
    }),
    makeRecord({
      id: "r5",
      channel: "offer",
      verdict: "High Risk",
      riskScore: 92,
      scamCategory: "Investment & Cryptocurrency Scams",
      analyzedAt: "2026-10-15T09:00:00.000Z",
    }),
  ];

  const allSummary = computeScamAnalytics(
    records,
    { timeRange: "all", category: "all", riskLevel: "all" },
    {},
    FIXED_NOW
  );

  assert.equal(allSummary.totalAnalyses, 5);
  assert.equal(allSummary.highRiskCount, 2);
  assert.equal(allSummary.suspiciousCount, 1);
  assert.equal(allSummary.lowRiskCount, 1);
  assert.equal(allSummary.safeCount, 1);
  assert.equal(allSummary.averageRiskScore, Math.round((88 + 54 + 24 + 6 + 92) / 5));
  assert.equal(allSummary.mostAnalyzedChannel, "Emails");
  assert.equal(allSummary.dailyTrend.length, 4);
  assert.equal(allSummary.recentHighRiskFindings.length, 2);
});

test("4. Filtering by 7d, 30d, category, and riskLevel works accurately", () => {
  const records: AnalysisRecord[] = [
    makeRecord({
      id: "recent-bank",
      verdict: "High Risk",
      riskScore: 90,
      scamCategory: "Bank & Payment Impersonation",
      analyzedAt: "2026-12-04T10:00:00.000Z",
    }),
    makeRecord({
      id: "mid-job",
      verdict: "Suspicious",
      riskScore: 55,
      scamCategory: "Fake Job & Recruitment Offers",
      analyzedAt: "2026-11-20T10:00:00.000Z",
    }),
    makeRecord({
      id: "old-crypto",
      verdict: "High Risk",
      riskScore: 85,
      scamCategory: "Investment & Cryptocurrency Scams",
      analyzedAt: "2026-09-01T10:00:00.000Z",
    }),
  ];

  const last7 = computeScamAnalytics(
    records,
    { timeRange: "7d", category: "all", riskLevel: "all" },
    {},
    FIXED_NOW
  );
  assert.equal(last7.totalAnalyses, 1);

  const last30 = computeScamAnalytics(
    records,
    { timeRange: "30d", category: "all", riskLevel: "all" },
    {},
    FIXED_NOW
  );
  assert.equal(last30.totalAnalyses, 2);

  const highOnly = computeScamAnalytics(
    records,
    { timeRange: "all", category: "all", riskLevel: "High Risk" },
    {},
    FIXED_NOW
  );
  assert.equal(highOnly.totalAnalyses, 2);

  const jobsOnly = computeScamAnalytics(
    records,
    { timeRange: "all", category: "Fake Job Offers", riskLevel: "all" },
    {},
    FIXED_NOW
  );
  assert.equal(jobsOnly.totalAnalyses, 1);
  assert.equal(normalizeScamCategoryLabel("Delivery & Parcel Scams"), "Delivery Scams");
});

test("5. CSV export excludes private message content and neutralizes spreadsheet formulas", () => {
  const rec = makeRecord({
    id: "rec-csv",
    channel: "email",
    verdict: "High Risk",
    riskScore: 88,
    scamCategory: "Bank & Payment Impersonation",
    content: "PRIVATE_OTP_123456_DO_NOT_EXPORT",
    senderInfo: "victim.private@gmail.com",
    subject: "PRIVATE_SUBJECT_LINE",
  });
  rec.analysis.impersonatedEntity = "=HYPERLINK(\"http://evil.test\")";

  const summary = computeScamAnalytics(
    [rec],
    { timeRange: "all", category: "all", riskLevel: "all" },
    { "rec-csv-0": true },
    FIXED_NOW
  );
  const csv = buildAnalyticsSummaryCsv([rec], summary, { "rec-csv-0": true });

  assert.match(csv, /Total Analyses,1/);
  assert.match(csv, /Banking Phishing/);
  assert.match(csv, /1\/2/);
  // Must NEVER include private user content, sender info, or subject
  assert.ok(!csv.includes("PRIVATE_OTP_123456_DO_NOT_EXPORT"));
  assert.ok(!csv.includes("victim.private@gmail.com"));
  assert.ok(!csv.includes("PRIVATE_SUBJECT_LINE"));
  // Formula-injection safety prefix
  assert.ok(csv.includes("'=HYPERLINK"));
});
