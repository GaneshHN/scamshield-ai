/**
 * Pure analytics aggregation and privacy-safe CSV export helpers for the
 * Scam Intelligence & Security Analytics Dashboard.
 *
 * Privacy rules:
 * - Never exposes raw private message bodies, sender emails, or screenshots in
 *   analytics summaries or default CSV exports.
 * - Computes all category counts and trends strictly from actual local records.
 */

import type {
  AnalysisRecord,
  InputChannel,
  RiskVerdict,
} from "../types";

export type AnalyticsTimeRange = "7d" | "30d" | "all";
export type AnalyticsRiskFilter = "all" | RiskVerdict;

export interface AnalyticsFilterState {
  timeRange: AnalyticsTimeRange;
  category: string;
  riskLevel: AnalyticsRiskFilter;
}

export interface CategoryBucket {
  category: string;
  count: number;
}

export interface RiskDistributionBucket {
  verdict: RiskVerdict;
  count: number;
  color: string;
}

export interface DailyTrendPoint {
  date: string;
  total: number;
  highRisk: number;
  avgRiskScore: number;
}

export interface ChannelCountBucket {
  channel: InputChannel;
  label: string;
  count: number;
}

export interface HighRiskFindingSummary {
  id: string;
  analyzedAt: string;
  channel: InputChannel;
  verdict: RiskVerdict;
  riskScore: number;
  scamCategory: string;
  impersonatedEntity: string;
  redFlagCount: number;
}

export interface ScamAnalyticsSummary {
  totalAnalyses: number;
  highRiskCount: number;
  suspiciousCount: number;
  lowRiskCount: number;
  safeCount: number;
  averageRiskScore: number;
  topCategory: string;
  mostAnalyzedChannel: string;
  completedActionsCount: number;
  totalActionsCount: number;
  riskDistribution: RiskDistributionBucket[];
  categoryDistribution: CategoryBucket[];
  dailyTrend: DailyTrendPoint[];
  contentTypeBreakdown: ChannelCountBucket[];
  recentHighRiskFindings: HighRiskFindingSummary[];
  recentScans: HighRiskFindingSummary[];
  availableCategories: string[];
}

const CHANNEL_LABELS: Record<InputChannel, string> = {
  message: "Messages",
  email: "Emails",
  url: "URLs",
  offer: "Offers",
  screenshot: "Screenshots",
};

/** Maps variant AI category names onto consistent dashboard insight buckets. */
export function normalizeScamCategoryLabel(rawCategory: string): string {
  const trimmed = rawCategory.trim();
  if (!trimmed) return "Unclassified";
  const lower = trimmed.toLowerCase();

  if (lower.includes("legitimate") || lower === "safe") {
    return "Legitimate Communication";
  }
  if (lower.includes("bank") || lower.includes("otp") || lower.includes("payment")) {
    return "Banking Phishing";
  }
  if (lower.includes("job") || lower.includes("recruit") || lower.includes("employment")) {
    return "Fake Job Offers";
  }
  if (lower.includes("invest") || lower.includes("crypto")) {
    return "Investment Scams";
  }
  if (lower.includes("lottery") || lower.includes("prize") || lower.includes("sweepstakes") || lower.includes("advance-fee")) {
    return "Lottery & Advance-Fee Scams";
  }
  if (lower.includes("delivery") || lower.includes("parcel")) {
    return "Delivery Scams";
  }
  if (lower.includes("romance") || lower.includes("relationship")) {
    return "Romance Scams";
  }
  if (lower.includes("tech") || lower.includes("remote access") || lower.includes("support")) {
    return "Technical Support Scams";
  }
  if (lower.includes("impersonat") || lower.includes("phish") || lower.includes("social engineering")) {
    return "Impersonation & Phishing";
  }
  return trimmed;
}

/** Filters analysis records by time range, normalized category, and risk verdict. */
export function filterAnalysisRecords(
  records: AnalysisRecord[],
  filters: AnalyticsFilterState,
  now = new Date()
): AnalysisRecord[] {
  const nowMs = now.getTime();
  const cutoffMs =
    filters.timeRange === "7d"
      ? nowMs - 7 * 24 * 60 * 60 * 1000
      : filters.timeRange === "30d"
        ? nowMs - 30 * 24 * 60 * 60 * 1000
        : null;

  return records.filter((record) => {
    if (cutoffMs !== null) {
      const ts = new Date(record.analyzedAt).getTime();
      if (!Number.isFinite(ts) || ts < cutoffMs) {
        return false;
      }
    }

    if (
      filters.riskLevel !== "all" &&
      record.analysis.verdict !== filters.riskLevel
    ) {
      return false;
    }

    if (filters.category !== "all") {
      const normalized = normalizeScamCategoryLabel(record.analysis.scamCategory);
      if (normalized !== filters.category) {
        return false;
      }
    }

    return true;
  });
}

/** Aggregates filtered local records into dashboard metrics, charts, and safe summaries. */
export function computeScamAnalytics(
  allRecords: AnalysisRecord[],
  filters: AnalyticsFilterState,
  completedActionKeys: Record<string, boolean> = {},
  now = new Date()
): ScamAnalyticsSummary {
  const availableCategories = Array.from(
    new Set(
      allRecords.map((r) =>
        normalizeScamCategoryLabel(r.analysis.scamCategory)
      )
    )
  ).sort((a, b) => a.localeCompare(b));

  const filtered = filterAnalysisRecords(allRecords, filters, now);

  let highRiskCount = 0;
  let suspiciousCount = 0;
  let lowRiskCount = 0;
  let safeCount = 0;
  let scoreSum = 0;
  let completedActionsCount = 0;
  let totalActionsCount = 0;

  const categoryCounts = new Map<string, number>();
  const channelCounts = new Map<InputChannel, number>([
    ["message", 0],
    ["email", 0],
    ["url", 0],
    ["offer", 0],
    ["screenshot", 0],
  ]);
  const dayBuckets = new Map<
    string,
    { total: number; highRisk: number; scoreSum: number }
  >();

  for (const record of filtered) {
    const { verdict, riskScore, scamCategory, actionSteps } = record.analysis;
    scoreSum += riskScore;

    if (verdict === "High Risk") highRiskCount++;
    else if (verdict === "Suspicious") suspiciousCount++;
    else if (verdict === "Low Risk") lowRiskCount++;
    else safeCount++;

    const normCat = normalizeScamCategoryLabel(scamCategory);
    categoryCounts.set(normCat, (categoryCounts.get(normCat) ?? 0) + 1);

    channelCounts.set(
      record.channel,
      (channelCounts.get(record.channel) ?? 0) + 1
    );

    const parsedDate = new Date(record.analyzedAt);
    const dateKey = Number.isFinite(parsedDate.getTime())
      ? parsedDate.toISOString().slice(0, 10)
      : "Unknown";
    const day = dayBuckets.get(dateKey) ?? {
      total: 0,
      highRisk: 0,
      scoreSum: 0,
    };
    day.total += 1;
    if (verdict === "High Risk") day.highRisk += 1;
    day.scoreSum += riskScore;
    dayBuckets.set(dateKey, day);

    totalActionsCount += actionSteps.length;
    actionSteps.forEach((_, idx) => {
      if (completedActionKeys[`${record.id}-${idx}`]) {
        completedActionsCount++;
      }
    });
  }

  const totalAnalyses = filtered.length;
  const averageRiskScore =
    totalAnalyses > 0 ? Math.round(scoreSum / totalAnalyses) : 0;

  const categoryDistribution: CategoryBucket[] = Array.from(
    categoryCounts.entries()
  )
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));

  const nonLegitTop = categoryDistribution.find(
    (c) => c.category !== "Legitimate Communication"
  );
  const topCategory =
    nonLegitTop?.category ?? categoryDistribution[0]?.category ?? "None yet";

  const contentTypeBreakdown: ChannelCountBucket[] = (
    ["message", "email", "url", "offer", "screenshot"] as InputChannel[]
  ).map((ch) => ({
    channel: ch,
    label: CHANNEL_LABELS[ch],
    count: channelCounts.get(ch) ?? 0,
  }));

  const sortedChannels = [...contentTypeBreakdown].sort(
    (a, b) => b.count - a.count
  );
  const mostAnalyzedChannel =
    sortedChannels[0] && sortedChannels[0].count > 0
      ? sortedChannels[0].label
      : "None yet";

  const dailyTrend: DailyTrendPoint[] = Array.from(dayBuckets.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, stats]) => ({
      date,
      total: stats.total,
      highRisk: stats.highRisk,
      avgRiskScore: Math.round(stats.scoreSum / stats.total),
    }));

  const toSummaryRow = (r: AnalysisRecord): HighRiskFindingSummary => ({
    id: r.id,
    analyzedAt: r.analyzedAt,
    channel: r.channel,
    verdict: r.analysis.verdict,
    riskScore: r.analysis.riskScore,
    scamCategory: normalizeScamCategoryLabel(r.analysis.scamCategory),
    impersonatedEntity: r.analysis.impersonatedEntity || "None detected",
    redFlagCount: r.analysis.redFlags.length,
  });

  const sortedByRecent = [...filtered].sort(
    (a, b) =>
      new Date(b.analyzedAt).getTime() - new Date(a.analyzedAt).getTime()
  );

  const recentHighRiskFindings = sortedByRecent
    .filter((r) => r.analysis.verdict === "High Risk")
    .slice(0, 6)
    .map(toSummaryRow);

  const recentScans = sortedByRecent.slice(0, 6).map(toSummaryRow);

  const riskDistribution: RiskDistributionBucket[] = [
    { verdict: "High Risk", count: highRiskCount, color: "#f87171" },
    { verdict: "Suspicious", count: suspiciousCount, color: "#fbbf24" },
    { verdict: "Low Risk", count: lowRiskCount, color: "#60a5fa" },
    { verdict: "Safe", count: safeCount, color: "#34d399" },
  ];

  return {
    totalAnalyses,
    highRiskCount,
    suspiciousCount,
    lowRiskCount,
    safeCount,
    averageRiskScore,
    topCategory,
    mostAnalyzedChannel,
    completedActionsCount,
    totalActionsCount,
    riskDistribution,
    categoryDistribution,
    dailyTrend,
    contentTypeBreakdown,
    recentHighRiskFindings,
    recentScans,
    availableCategories,
  };
}

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  // Neutralize spreadsheet formula injection characters (=, +, -, @, tab, CR)
  const formulaSafe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(formulaSafe)) {
    return `"${formulaSafe.replace(/"/g, '""')}"`;
  }
  return formulaSafe;
}

/**
 * Generates a privacy-safe analytics summary CSV (excludes raw submitted message
 * contents, sender addresses, and screenshots by default).
 */
export function buildAnalyticsSummaryCsv(
  records: AnalysisRecord[],
  summary: ScamAnalyticsSummary,
  completedActionKeys: Record<string, boolean> = {}
): string {
  const lines: string[] = [
    "VerityCheck / ScamShield AI — Security Analytics Summary (Private Message Content Excluded)",
    `Total Analyses,${summary.totalAnalyses}`,
    `High Risk Detections,${summary.highRiskCount}`,
    `Suspicious Detections,${summary.suspiciousCount}`,
    `Low Risk Results,${summary.lowRiskCount}`,
    `Safe Results,${summary.safeCount}`,
    `Average Risk Score,${summary.averageRiskScore}`,
    `Top Scam Category,${escapeCsvCell(summary.topCategory)}`,
    `Completed Safety Actions,${summary.completedActionsCount}/${summary.totalActionsCount}`,
    "",
    "Check ID,Analyzed At,Channel,Verdict,Risk Score,Normalized Category,Impersonated Entity,Red Flag Count,URL Count,Completed Actions",
  ];

  for (const r of records) {
    const doneSteps = r.analysis.actionSteps.filter((_, idx) =>
      Boolean(completedActionKeys[`${r.id}-${idx}`])
    ).length;

    lines.push(
      [
        escapeCsvCell(r.id),
        escapeCsvCell(r.analyzedAt),
        escapeCsvCell(r.channel),
        escapeCsvCell(r.analysis.verdict),
        r.analysis.riskScore,
        escapeCsvCell(normalizeScamCategoryLabel(r.analysis.scamCategory)),
        escapeCsvCell(r.analysis.impersonatedEntity || "None detected"),
        r.analysis.redFlags.length,
        r.urlInspections.length,
        `${doneSteps}/${r.analysis.actionSteps.length}`,
      ].join(",")
    );
  }

  return lines.join("\n");
}
