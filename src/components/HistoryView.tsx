import React, { useMemo, useState } from "react";
import {
  Search,
  Trash2,
  ArrowUpRight,
  ShieldAlert,
  AlertTriangle,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { AnalysisRecord, RiskVerdict } from "../types";

interface HistoryViewProps {
  records: AnalysisRecord[];
  onOpenRecord: (record: AnalysisRecord) => void;
  onDeleteRecord: (id: string) => void;
  onClearHistory: () => void;
  onStartCheck: () => void;
  onOpenDemoMode?: () => void;
}

type VerdictFilter = "all" | "high" | "suspicious" | "safe";

/** Maps each risk verdict to its semantic icon, color tokens, and table label. */
function VerdictBadgeText({ verdict }: { verdict: RiskVerdict }) {
  switch (verdict) {
    case "High Risk":
      return (
        <span className="inline-flex items-center gap-1.5 font-mono text-xs uppercase font-bold text-red-400">
          <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
          High Risk
        </span>
      );
    case "Suspicious":
      return (
        <span className="inline-flex items-center gap-1.5 font-mono text-xs uppercase font-bold text-amber-400">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          Suspicious
        </span>
      );
    case "Low Risk":
      return (
        <span className="inline-flex items-center gap-1.5 font-mono text-xs uppercase font-bold text-blue-400">
          <Shield className="w-3.5 h-3.5 shrink-0" />
          Low Risk
        </span>
      );
    case "Safe":
    default:
      return (
        <span className="inline-flex items-center gap-1.5 font-mono text-xs uppercase font-bold text-emerald-400">
          <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
          Safe
        </span>
      );
  }
}

/**
 * Browser-local check archive with client-side keyword search, verdict filtering,
 * and actions to reopen or delete previously analyzed submissions.
 */
export const HistoryView: React.FC<HistoryViewProps> = ({
  records,
  onOpenRecord,
  onDeleteRecord,
  onClearHistory,
  onStartCheck,
  onOpenDemoMode,
}) => {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<VerdictFilter>("all");

  // Filter records by verdict tab and case-insensitive substring match across key fields.
  const filteredRecords = useMemo(() => {
    const q = search.trim().toLowerCase();
    return records.filter((item) => {
      if (filter === "high" && item.analysis.verdict !== "High Risk") return false;
      if (filter === "suspicious" && item.analysis.verdict !== "Suspicious")
        return false;
      if (
        filter === "safe" &&
        item.analysis.verdict !== "Safe" &&
        item.analysis.verdict !== "Low Risk"
      ) {
        return false;
      }

      if (!q) return true;
      const searchable = [
        item.content,
        item.senderInfo ?? "",
        item.subject ?? "",
        item.analysis.scamCategory,
        item.analysis.impersonatedEntity,
        item.analysis.summary,
      ]
        .join(" ")
        .toLowerCase();
      return searchable.includes(q);
    });
  }, [records, search, filter]);

  if (records.length === 0) {
    return (
      <section className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 p-10 text-center max-w-2xl mx-auto">
        <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-2">
          Local History
        </span>
        <h1 className="font-display text-2xl sm:text-3xl font-extrabold text-[#f8f9fa]">
          No recent checks yet
        </h1>
        <p className="mt-3 text-sm text-[#f8f9fa]/70 leading-relaxed">
          Every message, email, URL, or offer you analyze is saved only inside this
          browser&apos;s local storage (never uploaded as a permanent archive, and binary
          screenshots are excluded). Clear or delete items anytime.
        </p>
        <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
          <button
            type="button"
            onClick={onStartCheck}
            className="px-5 py-3 font-mono text-xs font-bold uppercase tracking-wider text-white bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] transition-colors cursor-pointer"
          >
            Analyze Your First Item
          </button>
          {onOpenDemoMode && (
            <button
              type="button"
              onClick={onOpenDemoMode}
              className="px-5 py-3 font-mono text-xs font-bold uppercase tracking-wider text-[#f8f9fa] bg-white/[0.06] border border-white/15 hover:bg-white/10 rounded-[4px] transition-colors cursor-pointer"
            >
              Try Guided Demo Mode
            </button>
          )}
        </div>
      </section>
    );
  }

  return (
    <section className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-2">
            Local Archive
          </span>
          <h1 className="font-display text-3xl sm:text-4xl font-extrabold tracking-[-0.04em] text-[#f8f9fa]">
            Recent checks
          </h1>
          <p className="mt-2 text-sm text-[#f8f9fa]/65">
            Stored locally in this browser. Click any entry to reopen its full assessment.
          </p>
        </div>

        <button
          type="button"
          onClick={onClearHistory}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 font-mono text-xs uppercase text-[#f8f9fa]/80 bg-white/[0.04] border border-white/10 hover:bg-red-500/10 hover:text-red-300 hover:border-red-500/30 rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Trash2 className="w-3.5 h-3.5" />
          <span>Clear History</span>
        </button>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-[#f8f9fa]/40 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by keyword, domain, brand, or category..."
            className="w-full pl-9 pr-3.5 py-2.5 text-sm bg-white/[0.03] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 focus:outline-none focus:border-[#3b82f6]"
          />
        </div>

        <div className="flex items-center gap-1 p-1 bg-white/10 rounded-[4px] overflow-x-auto">
          {(
            [
              { id: "all", label: "All" },
              { id: "high", label: "High Risk" },
              { id: "suspicious", label: "Suspicious" },
              { id: "safe", label: "Low / Safe" },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`px-3 py-1.5 font-mono text-xs uppercase rounded-[2px] transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                filter === tab.id
                  ? "bg-[#0f1012] text-[#f8f9fa] font-bold"
                  : "text-[#f8f9fa]/60 hover:text-[#f8f9fa]"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Records Table */}
      <div className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] overflow-hidden">
        {filteredRecords.length === 0 ? (
          <div className="p-8 text-center text-sm text-[#f8f9fa]/60">
            No checks match your current search or filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-white/10 bg-white/[0.03] font-mono text-[11px] uppercase tracking-wider text-[#f8f9fa]/55">
                  <th className="py-3 px-4">Verdict</th>
                  <th className="py-3 px-4">Category &amp; Excerpt</th>
                  <th className="py-3 px-4 text-right">Score</th>
                  <th className="py-3 px-4 text-right">Checked</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10 text-sm">
                {filteredRecords.map((item) => (
                  <tr
                    key={item.id}
                    className="hover:bg-white/[0.03] transition-colors"
                  >
                    <td className="py-3.5 px-4 whitespace-nowrap align-top">
                      <VerdictBadgeText verdict={item.analysis.verdict} />
                    </td>
                    <td className="py-3.5 px-4 max-w-xl align-top">
                      <div className="font-medium text-[#f8f9fa]">
                        {item.analysis.scamCategory}
                        {item.analysis.impersonatedEntity &&
                          item.analysis.impersonatedEntity !== "None detected" && (
                            <span className="text-[#f8f9fa]/55 font-normal">
                              {" "}
                              · {item.analysis.impersonatedEntity}
                            </span>
                          )}
                      </div>
                      <p className="mt-0.5 text-xs text-[#f8f9fa]/60 line-clamp-2 break-words">
                        {item.content || (item.hasScreenshot ? "Screenshot submission" : "")}
                      </p>
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono tabular-nums font-bold text-[#f8f9fa] whitespace-nowrap align-top">
                      {item.analysis.riskScore}/100
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono text-xs text-[#f8f9fa]/55 tabular-nums whitespace-nowrap align-top">
                      {new Date(item.analyzedAt).toLocaleDateString([], {
                        month: "short",
                        day: "numeric",
                      })}{" "}
                      ·{" "}
                      {new Date(item.analyzedAt).toLocaleTimeString([], {
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap align-top">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onOpenRecord(item)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 font-mono text-xs uppercase text-[#3b82f6] hover:bg-[#3b82f6]/10 rounded-[4px] transition-colors cursor-pointer"
                        >
                          <span>Open</span>
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteRecord(item.id)}
                          aria-label="Delete check from history"
                          className="p-1.5 text-[#f8f9fa]/40 hover:text-red-400 rounded-[4px] transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
};
