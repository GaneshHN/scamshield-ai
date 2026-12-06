import React, { Suspense, lazy, useMemo, useState } from "react";
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  AreaChart,
  Area,
} from "recharts";
import {
  BarChart3,
  ShieldAlert,
  AlertTriangle,
  ShieldCheck,
  Activity,
  Download,
  ArrowUpRight,
  ArrowRight,
  CheckCircle2,
} from "lucide-react";
import type { AnalysisRecord, SampleScenario } from "../types";
import { SAMPLE_SCENARIOS, SCAM_TACTICS } from "../data/scamReference";
import {
  AnalyticsFilterState,
  AnalyticsRiskFilter,
  AnalyticsTimeRange,
  buildAnalyticsSummaryCsv,
  computeScamAnalytics,
  filterAnalysisRecords,
} from "../utils/scamAnalytics";

const EvaluationPanel = lazy(() =>
  import("./EvaluationPanel").then((m) => ({ default: m.EvaluationPanel }))
);

interface ScamIntelligenceDashboardProps {
  records: AnalysisRecord[];
  completedActionKeys: Record<string, boolean>;
  onOpenRecord: (record: AnalysisRecord) => void;
  onStartCheck: () => void;
  onTestScenario: (scenario: SampleScenario) => void;
}

const TOOLTIP_STYLE = {
  backgroundColor: "#0f1012",
  border: "1px solid rgba(255,255,255,0.15)",
  borderRadius: "4px",
  color: "#f8f9fa",
  fontSize: "12px",
};

/**
 * Scam Intelligence & Security Analytics Dashboard.
 * Aggregates local browser analysis history into risk distributions, category
 * counts, daily trends, content-type comparisons, completed safety actions,
 * and privacy-safe CSV exports without exposing private message text.
 */
export const ScamIntelligenceDashboard: React.FC<
  ScamIntelligenceDashboardProps
> = ({
  records,
  completedActionKeys,
  onOpenRecord,
  onStartCheck,
  onTestScenario,
}) => {
  const [activeTab, setActiveTab] = useState<"telemetry" | "evaluation">(
    "telemetry"
  );
  const [filters, setFilters] = useState<AnalyticsFilterState>({
    timeRange: "all",
    category: "all",
    riskLevel: "all",
  });

  const analytics = useMemo(
    () => computeScamAnalytics(records, filters, completedActionKeys),
    [records, filters, completedActionKeys]
  );

  const filteredRecords = useMemo(
    () => filterAnalysisRecords(records, filters),
    [records, filters]
  );

  const handleExportCsv = () => {
    const csv = buildAnalyticsSummaryCsv(
      filteredRecords,
      analytics,
      completedActionKeys
    );
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `scamshield-analytics-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const nonZeroRiskDistribution = analytics.riskDistribution.filter(
    (b) => b.count > 0
  );

  return (
    <section
      aria-label="Scam Intelligence Dashboard"
      className="space-y-8"
    >
      {/* Header & Export Action */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-2">
            Security Telemetry
          </span>
          <h1 className="font-display text-3xl sm:text-4xl font-extrabold tracking-[-0.04em] text-[#f8f9fa]">
            Scam Intelligence Dashboard
          </h1>
          <p className="mt-2 text-sm text-[#f8f9fa]/65 max-w-2xl">
            Aggregated insights from your local browser checks—showing scam exposure
            trends and safety progress without exposing private message content.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-1 p-1 bg-white/10 rounded-[4px]">
            <button
              type="button"
              onClick={() => setActiveTab("telemetry")}
              className={`px-3 py-1.5 font-mono text-xs uppercase rounded-[2px] transition-colors cursor-pointer ${
                activeTab === "telemetry"
                  ? "bg-[#0f1012] text-[#f8f9fa] font-bold"
                  : "text-[#f8f9fa]/65 hover:text-[#f8f9fa]"
              }`}
            >
              History Analytics
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("evaluation")}
              className={`px-3 py-1.5 font-mono text-xs uppercase rounded-[2px] transition-colors cursor-pointer ${
                activeTab === "evaluation"
                  ? "bg-[#0f1012] text-[#f8f9fa] font-bold"
                  : "text-[#f8f9fa]/65 hover:text-[#f8f9fa]"
              }`}
            >
              Benchmark Evaluation
            </button>
          </div>

          {activeTab === "telemetry" && (
            <button
              type="button"
              disabled={analytics.totalAnalyses === 0}
              onClick={handleExportCsv}
              className="inline-flex items-center gap-2 px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-wider text-[#f8f9fa] bg-white/[0.06] border border-white/15 hover:bg-white/10 disabled:opacity-40 disabled:cursor-not-allowed rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Summary CSV</span>
            </button>
          )}
        </div>
      </div>

      {activeTab === "evaluation" ? (
        <Suspense
          fallback={
            <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 p-8 animate-pulse">
              <div className="h-6 w-56 bg-white/10 rounded" />
            </div>
          }
        >
          <EvaluationPanel />
        </Suspense>
      ) : (
        <>

      {/* Filter Bar */}
      <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3 p-4 rounded-[6px] bg-[#0f1012]/90 border border-white/10">
        <div className="flex items-center gap-1 p-1 bg-white/10 rounded-[4px] overflow-x-auto">
          {(
            [
              { id: "7d", label: "Last 7 Days" },
              { id: "30d", label: "Last 30 Days" },
              { id: "all", label: "All Time" },
            ] as Array<{ id: AnalyticsTimeRange; label: string }>
          ).map((range) => (
            <button
              key={range.id}
              type="button"
              onClick={() =>
                setFilters((prev) => ({ ...prev, timeRange: range.id }))
              }
              className={`px-3 py-1.5 font-mono text-xs uppercase rounded-[2px] transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                filters.timeRange === range.id
                  ? "bg-[#0f1012] text-[#f8f9fa] font-bold"
                  : "text-[#f8f9fa]/60 hover:text-[#f8f9fa]"
              }`}
            >
              {range.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <label
              htmlFor="analytics-category-filter"
              className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/55"
            >
              Category
            </label>
            <select
              id="analytics-category-filter"
              value={filters.category}
              onChange={(e) =>
                setFilters((prev) => ({ ...prev, category: e.target.value }))
              }
              className="px-3 py-2 text-xs bg-[#16181b] border border-white/15 rounded-[4px] text-[#f8f9fa] focus:outline-none focus:border-[#3b82f6]"
            >
              <option value="all">All Categories</option>
              {analytics.availableCategories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-2">
            <label
              htmlFor="analytics-risk-filter"
              className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/55"
            >
              Risk Level
            </label>
            <select
              id="analytics-risk-filter"
              value={filters.riskLevel}
              onChange={(e) =>
                setFilters((prev) => ({
                  ...prev,
                  riskLevel: e.target.value as AnalyticsRiskFilter,
                }))
              }
              className="px-3 py-2 text-xs bg-[#16181b] border border-white/15 rounded-[4px] text-[#f8f9fa] focus:outline-none focus:border-[#3b82f6]"
            >
              <option value="all">All Verdicts</option>
              <option value="High Risk">High Risk</option>
              <option value="Suspicious">Suspicious</option>
              <option value="Low Risk">Low Risk</option>
              <option value="Safe">Safe</option>
            </select>
          </div>
        </div>
      </div>

      {/* Empty History State vs. Populated Analytics */}
      {records.length === 0 ? (
        <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 p-10 text-center space-y-4">
          <BarChart3 className="w-8 h-8 text-[#3b82f6] mx-auto" />
          <h2 className="font-display text-2xl font-extrabold text-[#f8f9fa]">
            No local checks analyzed yet
          </h2>
          <p className="text-sm text-[#f8f9fa]/65 max-w-xl mx-auto leading-relaxed">
            Run checks in the Analyzer to populate your personal scam risk trends,
            category counts, and completed safety action metrics.
          </p>
          <button
            type="button"
            onClick={onStartCheck}
            className="px-5 py-3 font-mono text-xs font-bold uppercase tracking-wider text-white bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] transition-colors cursor-pointer"
          >
            Analyze Your First Item
          </button>
        </div>
      ) : analytics.totalAnalyses === 0 ? (
        <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 p-8 text-center space-y-3">
          <p className="text-sm text-[#f8f9fa]/70">
            No checks match the selected time range, category, or risk filter.
          </p>
          <button
            type="button"
            onClick={() =>
              setFilters({ timeRange: "all", category: "all", riskLevel: "all" })
            }
            className="px-4 py-2 font-mono text-xs uppercase text-[#3b82f6] bg-[#3b82f6]/10 border border-[#3b82f6]/30 rounded-[4px] cursor-pointer"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <>
          {/* Overview KPI Cards */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
            <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/55">
                Total Analyses
              </div>
              <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-[#f8f9fa]">
                {analytics.totalAnalyses}
              </div>
            </div>

            <div className="bg-[#0f1012]/90 border border-red-500/25 rounded-[6px] p-4">
              <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-red-400">
                <span>High Risk</span>
                <ShieldAlert className="w-3.5 h-3.5" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-red-400">
                {analytics.highRiskCount}
              </div>
            </div>

            <div className="bg-[#0f1012]/90 border border-amber-500/25 rounded-[6px] p-4">
              <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-amber-400">
                <span>Suspicious</span>
                <AlertTriangle className="w-3.5 h-3.5" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-amber-400">
                {analytics.suspiciousCount}
              </div>
            </div>

            <div className="bg-[#0f1012]/90 border border-emerald-500/25 rounded-[6px] p-4">
              <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-emerald-400">
                <span>Low / Safe</span>
                <ShieldCheck className="w-3.5 h-3.5" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-emerald-400">
                {analytics.lowRiskCount + analytics.safeCount}
              </div>
            </div>

            <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
              <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/55">
                <span>Avg Risk Score</span>
                <Activity className="w-3.5 h-3.5 text-[#3b82f6]" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-[#f8f9fa]">
                {analytics.averageRiskScore}
                <span className="text-xs font-normal text-[#f8f9fa]/45">
                  /100
                </span>
              </div>
            </div>

            <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
              <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/55">
                <span>Actions Done</span>
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold tabular-nums text-[#f8f9fa]">
                {analytics.completedActionsCount}
                <span className="text-xs font-normal text-[#f8f9fa]/45">
                  /{analytics.totalActionsCount}
                </span>
              </div>
            </div>
          </div>

          {/* User Activity Insights Strip */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/50">
                Most Common Scam Category
              </div>
              <div className="mt-1 text-sm font-semibold text-[#f8f9fa] truncate">
                {analytics.topCategory}
              </div>
            </div>
            <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/50">
                Most Frequently Analyzed Channel
              </div>
              <div className="mt-1 text-sm font-semibold text-[#f8f9fa]">
                {analytics.mostAnalyzedChannel}
              </div>
            </div>
            <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/50">
                Saved High-Risk Reports
              </div>
              <div className="mt-1 text-sm font-semibold text-red-400">
                {analytics.highRiskCount} stored locally
              </div>
            </div>
          </div>

          {/* Charts Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* 1. Risk Distribution Chart */}
            <div className="min-w-0 bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-5 space-y-4">
              <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                Risk Distribution
              </h2>
              <div className="h-60 w-full min-w-0">
                <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                  <PieChart>
                    <Pie
                      data={nonZeroRiskDistribution}
                      dataKey="count"
                      nameKey="verdict"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={84}
                      paddingAngle={3}
                    >
                      {nonZeroRiskDistribution.map((entry) => (
                        <Cell key={entry.verdict} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex flex-wrap gap-4 justify-center text-xs font-mono">
                {analytics.riskDistribution.map((item) => (
                  <span
                    key={item.verdict}
                    className="inline-flex items-center gap-1.5 text-[#f8f9fa]/80"
                  >
                    <span
                      className="w-2.5 h-2.5 rounded-full"
                      style={{ backgroundColor: item.color }}
                    />
                    <span>
                      {item.verdict}: {item.count}
                    </span>
                  </span>
                ))}
              </div>
            </div>

            {/* 2. Scam Category Distribution Chart */}
            <div className="min-w-0 bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-5 space-y-4">
              <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                Scam Category Distribution
              </h2>
              <div className="h-64 w-full min-w-0">
                <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                  <BarChart
                    data={analytics.categoryDistribution.slice(0, 6)}
                    layout="vertical"
                    margin={{ top: 4, right: 16, left: 10, bottom: 4 }}
                  >
                    <CartesianGrid
                      strokeDasharray="3 3"
                      stroke="rgba(255,255,255,0.08)"
                    />
                    <XAxis
                      type="number"
                      allowDecimals={false}
                      stroke="rgba(248,249,250,0.45)"
                      fontSize={11}
                    />
                    <YAxis
                      type="category"
                      dataKey="category"
                      width={150}
                      stroke="rgba(248,249,250,0.75)"
                      fontSize={11}
                    />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 3. Daily Analysis Trend Chart */}
            <div className="min-w-0 bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-5 space-y-4">
              <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                Daily Analysis Trend
              </h2>
              <div className="h-60 w-full min-w-0">
                <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                  <AreaChart
                    data={analytics.dailyTrend}
                    margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                  >
                    <CartesianGrid
                      strokeDasharray="3 3"
                      stroke="rgba(255,255,255,0.08)"
                    />
                    <XAxis
                      dataKey="date"
                      stroke="rgba(248,249,250,0.45)"
                      fontSize={11}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="rgba(248,249,250,0.45)"
                      fontSize={11}
                    />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Area
                      type="monotone"
                      dataKey="total"
                      name="Total Checks"
                      stroke="#3b82f6"
                      fill="#3b82f6"
                      fillOpacity={0.2}
                    />
                    <Area
                      type="monotone"
                      dataKey="highRisk"
                      name="High Risk"
                      stroke="#f87171"
                      fill="#f87171"
                      fillOpacity={0.2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 4. Content Types Analyzed */}
            <div className="min-w-0 bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-5 space-y-4">
              <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                Content Types Analyzed
              </h2>
              <div className="h-60 w-full min-w-0">
                <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                  <BarChart
                    data={analytics.contentTypeBreakdown}
                    margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                  >
                    <CartesianGrid
                      strokeDasharray="3 3"
                      stroke="rgba(255,255,255,0.08)"
                    />
                    <XAxis
                      dataKey="label"
                      stroke="rgba(248,249,250,0.55)"
                      fontSize={11}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="rgba(248,249,250,0.45)"
                      fontSize={11}
                    />
                    <Tooltip contentStyle={TOOLTIP_STYLE} />
                    <Bar
                      dataKey="count"
                      name="Checks"
                      fill="#60a5fa"
                      radius={[4, 4, 0, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Recent High-Risk Findings (Metadata Only — No Private Text) */}
          <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] overflow-hidden">
            <div className="p-5 border-b border-white/10 flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                Recent High-Risk Findings
              </h2>
              <span className="font-mono text-[11px] text-[#f8f9fa]/50">
                Private message text hidden in analytics summary
              </span>
            </div>

            {analytics.recentHighRiskFindings.length === 0 ? (
              <div className="p-6 text-sm text-[#f8f9fa]/60">
                No High Risk findings recorded in the current filter window.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-white/10 bg-white/[0.03] font-mono text-[11px] uppercase tracking-wider text-[#f8f9fa]/55">
                      <th className="py-3 px-4">Category</th>
                      <th className="py-3 px-4">Channel</th>
                      <th className="py-3 px-4">Impersonated Entity</th>
                      <th className="py-3 px-4 text-right">Flags</th>
                      <th className="py-3 px-4 text-right">Score</th>
                      <th className="py-3 px-4 text-right">Open</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {analytics.recentHighRiskFindings.map((item) => {
                      const original = records.find((r) => r.id === item.id);
                      return (
                        <tr key={item.id} className="hover:bg-white/[0.02]">
                          <td className="py-3 px-4 font-medium text-[#f8f9fa]">
                            {item.scamCategory}
                          </td>
                          <td className="py-3 px-4 font-mono text-xs uppercase text-[#f8f9fa]/70">
                            {item.channel}
                          </td>
                          <td className="py-3 px-4 text-xs text-[#f8f9fa]/70">
                            {item.impersonatedEntity}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-[#f8f9fa]/70">
                            {item.redFlagCount}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums font-bold text-red-400">
                            {item.riskScore}/100
                          </td>
                          <td className="py-3 px-4 text-right">
                            {original && (
                              <button
                                type="button"
                                onClick={() => onOpenRecord(original)}
                                className="inline-flex items-center gap-1 font-mono text-xs uppercase text-[#3b82f6] hover:text-blue-400 cursor-pointer"
                              >
                                <span>Inspect</span>
                                <ArrowUpRight className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {/* Educational Reference Section: Common Scam Tactics (No Invented Real-Time Stats) */}
      <div className="space-y-4 pt-2 border-t border-white/10">
        <div>
          <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-1">
            Awareness Guide
          </span>
          <h2 className="font-display text-2xl font-extrabold tracking-tight text-[#f8f9fa]">
            Common Scam Tactics
          </h2>
          <p className="mt-1 text-xs text-[#f8f9fa]/60">
            Educational patterns from VerityCheck&apos;s reference library to help you
            spot social-engineering tactics early.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {SCAM_TACTICS.slice(0, 3).map((tactic) => {
            const linked =
              SAMPLE_SCENARIOS.find((s) => s.id === tactic.linkedScenarioId) ??
              SAMPLE_SCENARIOS[0];
            return (
              <div
                key={tactic.id}
                className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4 flex flex-col justify-between gap-3"
              >
                <div>
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#3b82f6]">
                    {tactic.frequency}
                  </div>
                  <h3 className="mt-1 font-display text-base font-bold text-[#f8f9fa]">
                    {tactic.title}
                  </h3>
                  <p className="mt-1.5 text-xs text-[#f8f9fa]/65 leading-relaxed">
                    {tactic.defenseHabit}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onTestScenario(linked)}
                  className="inline-flex items-center gap-1 font-mono text-[11px] uppercase font-bold text-[#3b82f6] hover:text-blue-400 cursor-pointer"
                >
                  <span>Load example</span>
                  <ArrowRight className="w-3 h-3" />
                </button>
              </div>
            );
          })}
        </div>
      </div>
        </>
      )}
    </section>
  );
};
