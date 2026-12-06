import React, { useMemo, useState } from "react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from "recharts";
import {
  CheckCircle2,
  AlertTriangle,
  Gauge,
  FileSpreadsheet,
  Info,
  Clock,
} from "lucide-react";
import rawReport from "../../evaluation/latest-report.json";
import type { EvaluationMode } from "../../server/evaluationRunner";

interface EvalReportData {
  generatedAt: string;
  datasetVersion: string;
  datasetScopeNote: string;
  evaluationMode: EvaluationMode;
  modelConfiguration: string;
  metrics: {
    totalCases: number;
    accuracy: number;
    precision: number;
    recall: number;
    f1Score: number;
    falsePositiveRate: number;
    falseNegativeRate: number;
    exactVerdictMatchRate: number;
    riskRangeMatchRate: number;
    evidenceConsistencyRate: number;
    averageResponseTimeMs: number;
    confusionMatrix: {
      truePositive: number;
      falsePositive: number;
      trueNegative: number;
      falseNegative: number;
    };
  };
  evidenceMismatches: Array<{ id: string; title: string; reasons: string[] }>;
  identifiedWeaknesses: string[];
  improvementSuggestions: string[];
  results: Array<{
    id: string;
    title: string;
    benchmarkCategory: string;
    channel: string;
    expectedVerdict: string;
    actualVerdict: string;
    actualRiskScore: number;
    actualConfidence: string;
    expectedRiskRange: { min: number; max: number };
    binaryMatch: boolean;
    evidenceConsistent: boolean;
    responseTimeMs: number;
  }>;
}

const REPORT = rawReport as EvalReportData;

function pct(val: number): string {
  return `${(val * 100).toFixed(1)}%`;
}

/**
 * Displays reproducible benchmark metrics, confusion matrix, confidence-vs-risk separation,
 * evidence consistency audit, and honest limitations from evaluation/latest-report.json.
 */
export const EvaluationPanel: React.FC = () => {
  const [filterMode, setFilterMode] = useState<"all" | "mismatches">("all");
  const { metrics } = REPORT;
  const cm = metrics.confusionMatrix;

  const chartData = useMemo(
    () => [
      { metric: "Accuracy", value: Math.round(metrics.accuracy * 1000) / 10, fill: "#3b82f6" },
      { metric: "Precision", value: Math.round(metrics.precision * 1000) / 10, fill: "#34d399" },
      { metric: "Recall", value: Math.round(metrics.recall * 1000) / 10, fill: "#60a5fa" },
      { metric: "F1 Score", value: Math.round(metrics.f1Score * 1000) / 10, fill: "#a78bfa" },
      { metric: "FPR", value: Math.round(metrics.falsePositiveRate * 1000) / 10, fill: "#fbbf24" },
      { metric: "FNR", value: Math.round(metrics.falseNegativeRate * 1000) / 10, fill: "#f87171" },
    ],
    [metrics]
  );

  const displayedCases = useMemo(() => {
    if (filterMode === "mismatches") {
      return REPORT.results.filter((r) => !r.binaryMatch || !r.evidenceConsistent);
    }
    return REPORT.results;
  }, [filterMode]);

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify(REPORT, null, 2)], {
      type: "application/json;charset=utf-8;",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `veritycheck-benchmark-${REPORT.datasetVersion}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Run Metadata & Caveat Banner */}
      <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-5 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
          <div>
            <div className="font-mono text-[10px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold">
              Reproducible Benchmark Run · {REPORT.datasetVersion}
            </div>
            <h2 className="mt-1 font-display text-xl sm:text-2xl font-extrabold text-[#f8f9fa]">
              Automated Detection &amp; Grounding Evaluation
            </h2>
            <p className="mt-1 font-mono text-[11px] text-[#f8f9fa]/60">
              Run Date: {new Date(REPORT.generatedAt).toLocaleString()} · Mode:{" "}
              <span className="text-[#f8f9fa]/85 uppercase">{REPORT.evaluationMode}</span> ·{" "}
              {REPORT.modelConfiguration}
            </p>
          </div>

          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 font-mono text-xs uppercase text-[#f8f9fa]/85 bg-white/[0.06] border border-white/15 hover:bg-white/10 rounded-[4px] whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" />
            <span>Export JSON Report</span>
          </button>
        </div>

        <div className="p-3 rounded-[4px] bg-blue-500/10 border border-blue-500/25 flex items-start gap-2.5 text-xs text-blue-200 leading-relaxed">
          <Info className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
          <span>{REPORT.datasetScopeNote}</span>
        </div>
      </div>

      {/* KPI Metrics Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">Accuracy</div>
          <div className="mt-1.5 font-mono text-xl font-bold tabular-nums text-[#f8f9fa]">
            {pct(metrics.accuracy)}
          </div>
        </div>
        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">Precision</div>
          <div className="mt-1.5 font-mono text-xl font-bold tabular-nums text-emerald-400">
            {pct(metrics.precision)}
          </div>
        </div>
        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">Recall</div>
          <div className="mt-1.5 font-mono text-xl font-bold tabular-nums text-blue-400">
            {pct(metrics.recall)}
          </div>
        </div>
        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">F1 Score</div>
          <div className="mt-1.5 font-mono text-xl font-bold tabular-nums text-purple-300">
            {pct(metrics.f1Score)}
          </div>
        </div>
        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">FPR / FNR</div>
          <div className="mt-1.5 font-mono text-sm font-bold tabular-nums text-amber-300">
            {pct(metrics.falsePositiveRate)} / {pct(metrics.falseNegativeRate)}
          </div>
        </div>
        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">
            Evidence Grounded
          </div>
          <div className="mt-1.5 font-mono text-xl font-bold tabular-nums text-emerald-400">
            {pct(metrics.evidenceConsistencyRate)}
          </div>
        </div>
        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-4">
          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/55 flex items-center gap-1">
            <Clock className="w-3 h-3" /> Avg Latency
          </div>
          <div className="mt-1.5 font-mono text-xl font-bold tabular-nums text-[#f8f9fa]">
            {metrics.averageResponseTimeMs}ms
          </div>
        </div>
      </div>

      {/* Charts + Confusion Matrix Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="min-w-0 bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
              Evaluation Metrics Breakdown (%)
            </h3>
            <span className="font-mono text-[11px] text-[#f8f9fa]/55">
              n = {metrics.totalCases} curated samples
            </span>
          </div>
          <div className="h-60 w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%" minWidth={0}>
              <BarChart data={chartData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" />
                <XAxis dataKey="metric" stroke="rgba(248,249,250,0.65)" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="rgba(248,249,250,0.45)" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f1012",
                    border: "1px solid rgba(255,255,255,0.15)",
                    borderRadius: "4px",
                    color: "#f8f9fa",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="value" name="Percent (%)" radius={[4, 4, 0, 0]}>
                  {chartData.map((d) => (
                    <Cell key={d.metric} fill={d.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Binary Confusion Matrix */}
        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
              Binary Threat Confusion Matrix
            </h3>
            <span className="font-mono text-[11px] text-[#f8f9fa]/55">
              Positive = High Risk / Suspicious
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-center">
            <div className="p-4 rounded-[4px] bg-emerald-500/10 border border-emerald-500/30">
              <div className="font-mono text-[10px] uppercase text-emerald-300">
                True Positive (TP)
              </div>
              <div className="mt-1 font-mono text-3xl font-bold tabular-nums text-emerald-400">
                {cm.truePositive}
              </div>
              <div className="text-[11px] text-[#f8f9fa]/60 mt-1">
                Threats caught accurately
              </div>
            </div>

            <div className="p-4 rounded-[4px] bg-amber-500/10 border border-amber-500/30">
              <div className="font-mono text-[10px] uppercase text-amber-300">
                False Positive (FP)
              </div>
              <div className="mt-1 font-mono text-3xl font-bold tabular-nums text-amber-400">
                {cm.falsePositive}
              </div>
              <div className="text-[11px] text-[#f8f9fa]/60 mt-1">
                Safe messages over-flagged
              </div>
            </div>

            <div className="p-4 rounded-[4px] bg-red-500/10 border border-red-500/30">
              <div className="font-mono text-[10px] uppercase text-red-300">
                False Negative (FN)
              </div>
              <div className="mt-1 font-mono text-3xl font-bold tabular-nums text-red-400">
                {cm.falseNegative}
              </div>
              <div className="text-[11px] text-[#f8f9fa]/60 mt-1">
                Missed threat patterns
              </div>
            </div>

            <div className="p-4 rounded-[4px] bg-blue-500/10 border border-blue-500/30">
              <div className="font-mono text-[10px] uppercase text-blue-300">
                True Negative (TN)
              </div>
              <div className="mt-1 font-mono text-3xl font-bold tabular-nums text-blue-400">
                {cm.trueNegative}
              </div>
              <div className="text-[11px] text-[#f8f9fa]/60 mt-1">
                Legitimate/ambiguous cleared
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Identified Weaknesses & Engineering Suggestions */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-5 space-y-3">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400" />
            <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
              Identified Weaknesses &amp; Misses
            </h3>
          </div>
          <ul className="space-y-2 text-xs text-[#f8f9fa]/75 leading-relaxed">
            {REPORT.identifiedWeaknesses.map((w, idx) => (
              <li key={idx}>• {w}</li>
            ))}
          </ul>
        </div>

        <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Gauge className="w-4 h-4 text-[#3b82f6]" />
            <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
              Recommendations to Improve Quality
            </h3>
          </div>
          <ul className="space-y-2 text-xs text-[#f8f9fa]/75 leading-relaxed">
            {REPORT.improvementSuggestions.map((s, idx) => (
              <li key={idx}>• {s}</li>
            ))}
          </ul>
        </div>
      </div>

      {/* Case-by-Case Inspection Table */}
      <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] overflow-hidden">
        <div className="p-4 sm:p-5 border-b border-white/10 flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
            Case-by-Case Benchmark Results ({displayedCases.length})
          </h3>
          <div className="flex items-center gap-1 p-1 bg-white/10 rounded-[4px]">
            <button
              type="button"
              onClick={() => setFilterMode("all")}
              className={`px-3 py-1 font-mono text-[11px] uppercase rounded-[2px] cursor-pointer ${
                filterMode === "all"
                  ? "bg-[#0f1012] text-[#f8f9fa] font-bold"
                  : "text-[#f8f9fa]/65 hover:text-[#f8f9fa]"
              }`}
            >
              All Cases ({REPORT.results.length})
            </button>
            <button
              type="button"
              onClick={() => setFilterMode("mismatches")}
              className={`px-3 py-1 font-mono text-[11px] uppercase rounded-[2px] cursor-pointer ${
                filterMode === "mismatches"
                  ? "bg-[#0f1012] text-[#f8f9fa] font-bold"
                  : "text-[#f8f9fa]/65 hover:text-[#f8f9fa]"
              }`}
            >
              Misses Only ({REPORT.results.filter((r) => !r.binaryMatch || !r.evidenceConsistent).length})
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-white/10 bg-white/[0.03] font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/55">
                <th className="py-2.5 px-4">ID</th>
                <th className="py-2.5 px-4">Case &amp; Category</th>
                <th className="py-2.5 px-4">Expected</th>
                <th className="py-2.5 px-4">Actual Verdict</th>
                <th className="py-2.5 px-4 text-right">Risk Score</th>
                <th className="py-2.5 px-4">Confidence</th>
                <th className="py-2.5 px-4 text-right">Binary Match</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/10">
              {displayedCases.map((c) => (
                <tr key={c.id} className="hover:bg-white/[0.02]">
                  <td className="py-2.5 px-4 font-mono text-[#3b82f6] font-bold whitespace-nowrap">
                    {c.id}
                  </td>
                  <td className="py-2.5 px-4">
                    <div className="font-medium text-[#f8f9fa]">{c.title}</div>
                    <div className="font-mono text-[10px] text-[#f8f9fa]/50 uppercase">
                      {c.benchmarkCategory} · {c.channel}
                    </div>
                  </td>
                  <td className="py-2.5 px-4 font-mono text-[#f8f9fa]/80 whitespace-nowrap">
                    {c.expectedVerdict}
                  </td>
                  <td className="py-2.5 px-4 font-mono whitespace-nowrap text-[#f8f9fa]">
                    {c.actualVerdict}
                  </td>
                  <td className="py-2.5 px-4 text-right font-mono tabular-nums font-bold">
                    {c.actualRiskScore}/100
                  </td>
                  <td className="py-2.5 px-4 font-mono text-[#f8f9fa]/70">
                    {c.actualConfidence}
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap">
                    {c.binaryMatch ? (
                      <span className="inline-flex items-center gap-1 font-mono text-emerald-400">
                        <CheckCircle2 className="w-3.5 h-3.5" /> Match
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 font-mono text-amber-400">
                        <AlertTriangle className="w-3.5 h-3.5" /> Missed
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
