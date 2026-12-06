import React, { useMemo, useState } from "react";
import {
  ShieldAlert,
  AlertTriangle,
  ShieldCheck,
  Shield,
  Check,
  Copy,
  Send,
  CheckCircle2,
  HelpCircle,
  Brain,
  Gauge,
  FileSearch,
  ChevronDown,
  ChevronUp,
  Languages,
} from "lucide-react";
import {
  AnalysisRecord,
  ConfidenceLevel,
  EvidenceStrength,
  RedFlag,
  RiskVerdict,
  SampleScenario,
} from "../types";
import { SAMPLE_SCENARIOS } from "../data/scamReference";
import { parseApiJson } from "../utils/api";
import { WebsiteIntelligencePanel } from "./WebsiteIntelligencePanel";
import { EmailForensicsPanel } from "./EmailForensicsPanel";

interface AssessmentReportProps {
  record: AnalysisRecord | null;
  isAnalyzing: boolean;
  onLoadScenario: (scenario: SampleScenario) => void;
  onOpenDemoMode?: () => void;
  onOpenRecovery?: (summary: string) => void;
  completedActionKeys?: Record<string, boolean>;
  onToggleActionKey?: (key: string) => void;
}

/** Maps overall risk verdict to icon, semantic colors, tier label, and plain-language guidance tone. */
function getVerdictPresentation(verdict: RiskVerdict, confidence?: ConfidenceLevel) {
  switch (verdict) {
    case "High Risk":
      return {
        label: "High Risk",
        tierSubtitle: "Likely Scam / Phishing",
        icon: ShieldAlert,
        surfaceClass: "bg-red-500/10 border-red-500/30",
        textClass: "text-red-400",
        barClass: "bg-red-500",
        guidanceTone:
          "Likely scam or phishing attempt — do not engage, reply, share codes, or click links.",
      };
    case "Suspicious":
      return {
        label: "Suspicious",
        tierSubtitle: "Warning Indicators Present",
        icon: AlertTriangle,
        surfaceClass: "bg-amber-500/10 border-amber-500/30",
        textClass: "text-amber-400",
        barClass: "bg-amber-400",
        guidanceTone:
          "Multiple warning signs detected — verify independently through an official app or website before acting.",
      };
    case "Low Risk":
      return {
        label: "Low Risk",
        tierSubtitle:
          confidence === "Low"
            ? "Inconclusive / Limited Context"
            : "Low Caution Advised",
        icon: Shield,
        surfaceClass: "bg-blue-500/10 border-blue-500/25",
        textClass: "text-blue-400",
        barClass: "bg-[#3b82f6]",
        guidanceTone:
          confidence === "Low"
            ? "Inconclusive due to limited context — verify the sender independently before acting."
            : "Minor caution advised — confirm sender identity if the message was unexpected.",
      };
    case "Safe":
    default:
      return {
        label: "Safe",
        tierSubtitle: "Likely Legitimate",
        icon: ShieldCheck,
        surfaceClass: "bg-emerald-500/10 border-emerald-500/30",
        textClass: "text-emerald-400",
        barClass: "bg-emerald-500",
        guidanceTone:
          "Likely legitimate based on observed evidence — still follow standard safe browsing habits.",
      };
  }
}

interface HighlightItem {
  title: string;
  severity: "High" | "Medium" | "Low";
  excerpt: string;
  explanation: string;
  tactic?: string;
}

interface HighlightSegment {
  text: string;
  highlight: HighlightItem | null;
}

/** Maps model certainty (separate from threat severity) to badge styling. */
function getConfidencePresentation(confidence: ConfidenceLevel) {
  switch (confidence) {
    case "High":
      return {
        label: "High Confidence",
        badgeClass: "bg-emerald-500/10 border-emerald-500/30 text-emerald-300",
      };
    case "Medium":
      return {
        label: "Medium Confidence",
        badgeClass: "bg-amber-500/10 border-amber-500/30 text-amber-300",
      };
    case "Low":
    default:
      return {
        label: "Low Confidence",
        badgeClass: "bg-white/5 border-white/20 text-[#f8f9fa]/80",
      };
  }
}

/** Maps observable evidence strength to badge styling. */
function getEvidencePresentation(strength: EvidenceStrength) {
  switch (strength) {
    case "Strong":
      return {
        label: "Strong Evidence",
        badgeClass: "bg-blue-500/10 border-blue-500/30 text-blue-300",
      };
    case "Moderate":
      return {
        label: "Moderate Evidence",
        badgeClass: "bg-white/5 border-white/20 text-[#f8f9fa]/85",
      };
    case "Weak":
    default:
      return {
        label: "Weak Evidence",
        badgeClass: "bg-white/5 border-white/15 text-[#f8f9fa]/65",
      };
  }
}

/**
 * Builds non-overlapping inline highlight segments for submitted text by matching
 * verbatim excerpts from both technical red flags and psychological tactics.
 */
function buildHighlightedText(
  content: string,
  redFlags: RedFlag[],
  tactics: NonNullable<AnalysisRecord["analysis"]["psychologicalTactics"]> = []
): HighlightSegment[] {
  const items: HighlightItem[] = [
    ...redFlags.map((f) => ({
      title: f.title,
      severity: f.severity,
      excerpt: f.excerpt,
      explanation: f.explanation,
      tactic: f.tactic,
    })),
    ...tactics.map((t) => ({
      title: t.technique,
      severity: t.severity,
      excerpt: t.evidence,
      explanation: t.explanation,
      tactic: t.technique,
    })),
  ];

  if (!content || items.length === 0) {
    return [{ text: content, highlight: null }];
  }

  const matches: Array<{ start: number; end: number; highlight: HighlightItem }> = [];
  const lowerContent = content.toLowerCase();

  for (const item of items) {
    const excerpt = item.excerpt?.trim();
    if (!excerpt || excerpt.length < 4) continue;
    const idx = lowerContent.indexOf(excerpt.toLowerCase());
    if (idx !== -1) {
      matches.push({ start: idx, end: idx + excerpt.length, highlight: item });
    }
  }

  if (matches.length === 0) {
    return [{ text: content, highlight: null }];
  }

  matches.sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start));

  const nonOverlapping: Array<{
    start: number;
    end: number;
    highlight: HighlightItem;
  }> = [];
  let cursor = 0;
  for (const m of matches) {
    if (m.start >= cursor) {
      nonOverlapping.push(m);
      cursor = m.end;
    }
  }

  const segments: HighlightSegment[] = [];
  let pos = 0;
  for (const m of nonOverlapping) {
    if (m.start > pos) {
      segments.push({ text: content.slice(pos, m.start), highlight: null });
    }
    segments.push({ text: content.slice(m.start, m.end), highlight: m.highlight });
    pos = m.end;
  }
  if (pos < content.length) {
    segments.push({ text: content.slice(pos), highlight: null });
  }

  return segments;
}

/**
 * Right-hand explainable risk assessment report displaying the verdict, distinct
 * risk score vs. model confidence/evidence strength, inline phrase highlights,
 * URL forensics, psychological manipulation indicators, interactive action steps,
 * and the contextual AI follow-up safety advisor.
 */
export const AssessmentReport: React.FC<AssessmentReportProps> = ({
  record,
  isAnalyzing,
  onLoadScenario,
  onOpenDemoMode,
  onOpenRecovery,
  completedActionKeys,
  onToggleActionKey,
}) => {
  const [localCheckedSteps, setLocalCheckedSteps] = useState<
    Record<string, boolean>
  >({});
  const checkedSteps = completedActionKeys ?? localCheckedSteps;
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [copiedReply, setCopiedReply] = useState(false);
  const [activeHighlight, setActiveHighlight] = useState<HighlightItem | null>(
    null
  );
  const [showRiskBreakdown, setShowRiskBreakdown] = useState(false);

  const [followUpInput, setFollowUpInput] = useState("");
  const [followUpAnswer, setFollowUpAnswer] = useState<string | null>(null);
  const [followUpQuestionAsked, setFollowUpQuestionAsked] = useState<string | null>(
    null
  );
  const [followUpLoading, setFollowUpLoading] = useState(false);
  const [followUpError, setFollowUpError] = useState<string | null>(null);

  const highlightedSegments = useMemo(() => {
    if (!record) return [];
    return buildHighlightedText(
      record.content,
      record.analysis.redFlags,
      record.analysis.psychologicalTactics ?? []
    );
  }, [record]);

  const hasInlineHighlights = highlightedSegments.some(
    (s) => s.highlight !== null
  );

  const toggleStep = (key: string) => {
    if (onToggleActionKey) {
      onToggleActionKey(key);
      return;
    }
    setLocalCheckedSteps((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  /** Formats the full assessment (verdict, score rationale, red flags, tactics, and actions) for clipboard export. */
  const handleCopyReport = async () => {
    if (!record) return;
    const { analysis } = record;
    const tactics = analysis.psychologicalTactics ?? [];
    const lines = [
      `VerityCheck Risk Assessment`,
      `Verdict: ${analysis.verdict} (Risk Score: ${analysis.riskScore}/100)`,
      ...(analysis.confidence
        ? [`Model Confidence: ${analysis.confidence}${analysis.evidenceStrength ? ` · Evidence Strength: ${analysis.evidenceStrength}` : ""}`]
        : []),
      `Category: ${analysis.scamCategory}`,
      `Impersonated Entity: ${analysis.impersonatedEntity}`,
      ``,
      `Summary: ${analysis.summary}`,
      ...(analysis.riskScoreExplanation
        ? [`Score Rationale: ${analysis.riskScoreExplanation}`]
        : []),
      ``,
      ...(analysis.redFlags.length > 0
        ? [
            `Risk Indicators:`,
            ...analysis.redFlags.map(
              (f, i) =>
                `${i + 1}. [${f.severity}] ${f.title}${f.tactic && f.tactic !== "None" ? ` (${f.tactic})` : ""} — ${f.explanation}`
            ),
            ``,
          ]
        : []),
      ...(tactics.length > 0
        ? [
            `Psychological Manipulation Tactics:`,
            ...tactics.map(
              (t, i) =>
                `${i + 1}. [${t.severity}] ${t.technique}: "${t.evidence}" — ${t.explanation}`
            ),
            ``,
          ]
        : []),
      `Recommended Actions:`,
      ...analysis.actionSteps.map(
        (s, i) => `${i + 1}. [${s.priority}] ${s.action}: ${s.detail}`
      ),
    ];

    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      setCopiedSummary(true);
      setTimeout(() => setCopiedSummary(false), 2000);
    } catch {
      // Clipboard unavailable
    }
  };

  const handleCopySafeReply = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedReply(true);
      setTimeout(() => setCopiedReply(false), 2000);
    } catch {
      // Ignore clipboard failure
    }
  };

  /** Submits a quick or custom follow-up question grounded in the active analysis to POST /api/follow-up. */
  const handleAskFollowUp = async (questionText?: string) => {
    if (!record) return;
    const q = (questionText ?? followUpInput).trim();
    if (!q || followUpLoading) return;

    setFollowUpLoading(true);
    setFollowUpError(null);
    setFollowUpQuestionAsked(q);

    try {
      const res = await fetch("/api/follow-up", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          question: q,
          originalContent: record.content,
          assessmentSummary: `${record.analysis.verdict} (${record.analysis.riskScore}/100) - ${record.analysis.scamCategory}: ${record.analysis.summary}`,
          explanationLanguage: record.analysis.explanationLanguage ?? "en",
        }),
      });
      const data = await parseApiJson<{ answer: string }>(
        res,
        "Unable to get follow-up guidance."
      );
      setFollowUpAnswer(data.answer);
      if (!questionText) {
        setFollowUpInput("");
      }
    } catch (err) {
      setFollowUpError(
        err instanceof Error ? err.message : "Unable to reach safety advisor."
      );
    } finally {
      setFollowUpLoading(false);
    }
  };

  if (isAnalyzing) {
    return (
      <section
        aria-label="Analyzing submission"
        className="border border-white/10 rounded-[6px] bg-[#0f1012]/80 p-6 sm:p-8 space-y-6"
      >
        <div className="flex items-start justify-between gap-4 animate-pulse">
          <div className="space-y-3 flex-1">
            <div className="h-4 w-36 bg-white/10 rounded" />
            <div className="h-7 w-72 max-w-full bg-white/10 rounded" />
            <div className="h-4 w-full bg-white/5 rounded" />
            <div className="h-4 w-5/6 bg-white/5 rounded" />
          </div>
          <div className="h-14 w-24 bg-white/10 rounded shrink-0" />
        </div>
        <div className="border-t border-white/10 pt-5 space-y-3 animate-pulse">
          <div className="h-4 w-44 bg-white/10 rounded" />
          <div className="h-16 w-full bg-white/5 rounded" />
          <div className="h-16 w-full bg-white/5 rounded" />
        </div>
        <div className="border-t border-white/10 pt-5 space-y-3 animate-pulse">
          <div className="h-4 w-48 bg-white/10 rounded" />
          <div className="h-12 w-full bg-white/5 rounded" />
          <div className="h-12 w-full bg-white/5 rounded" />
        </div>
      </section>
    );
  }

  if (!record) {
    return (
      <section aria-label="Assessment methodology" className="max-w-4xl">
        <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-2">
          Methodology
        </span>
        <h2 className="font-display text-3xl sm:text-5xl font-extrabold leading-[0.95] tracking-[-0.05em] text-[#f8f9fa] mb-6">
          Transparent explanation before you click, reply, or pay
        </h2>
        <p className="text-base sm:text-lg text-[#f8f9fa]/70 leading-relaxed max-w-2xl">
          VerityCheck examines technical domain patterns and social-engineering cues to
          tell you exactly why something looks risky and what to do next.
        </p>

        <div className="mt-5 flex flex-wrap gap-2">
          {[
            "Links Stay Unopened",
            "PSL Domain Forensics",
            "Risk Score ≠ Confidence",
            "Local Browser History Only",
          ].map((pill) => (
            <span
              key={pill}
              className="px-2.5 py-1 rounded-[4px] bg-white/[0.04] border border-white/10 font-mono text-[11px] text-[#f8f9fa]/75"
            >
              {pill}
            </span>
          ))}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-8 sm:gap-10 mt-10">
          <div>
            <h3 className="font-mono text-sm font-bold text-[#f8f9fa] mb-2 flex items-baseline gap-2">
              <span className="text-[#3b82f6]">01.</span>
              <span>FORENSICS</span>
            </h3>
            <p className="text-sm text-[#f8f9fa]/65 leading-relaxed">
              Separates subdomains from the true registered owner and spots lookalike
              characters without opening links.
            </p>
          </div>
          <div>
            <h3 className="font-mono text-sm font-bold text-[#f8f9fa] mb-2 flex items-baseline gap-2">
              <span className="text-[#3b82f6]">02.</span>
              <span>PRESSURE</span>
            </h3>
            <p className="text-sm text-[#f8f9fa]/65 leading-relaxed">
              Flags artificial account lockout countdowns and fake legal threats designed to
              rush you past verification.
            </p>
          </div>
          <div>
            <h3 className="font-mono text-sm font-bold text-[#f8f9fa] mb-2 flex items-baseline gap-2">
              <span className="text-[#3b82f6]">03.</span>
              <span>TRAPS</span>
            </h3>
            <p className="text-sm text-[#f8f9fa]/65 leading-relaxed">
              Identifies advance-fee processing charges, gift card requests, and
              off-platform payment redirects.
            </p>
          </div>
          <div>
            <h3 className="font-mono text-sm font-bold text-[#f8f9fa] mb-2 flex items-baseline gap-2">
              <span className="text-[#3b82f6]">04.</span>
              <span>RECOVERY</span>
            </h3>
            <p className="text-sm text-[#f8f9fa]/65 leading-relaxed">
              Provides an interactive safety checklist if you already clicked a link or
              shared personal information.
            </p>
          </div>
        </div>

        <div className="mt-12 p-6 sm:p-8 border border-white/15 rounded-lg bg-white/[0.02]">
          <h4 className="font-mono text-xs font-bold uppercase tracking-wider text-[#f8f9fa] mb-4">
            Instant Assessment Reports
          </h4>
          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              onClick={() => onLoadScenario(SAMPLE_SCENARIOS[0])}
              className="px-4 py-2 text-xs font-mono font-bold bg-[#f8f9fa] hover:bg-white text-[#0f1012] rounded-full transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Load Bank Phishing SMS
            </button>
            <button
              type="button"
              onClick={() => onLoadScenario(SAMPLE_SCENARIOS[2])}
              className="px-4 py-2 text-xs font-mono font-bold bg-[#f8f9fa] hover:bg-white text-[#0f1012] rounded-full transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Load Lookalike URL
            </button>
            {onOpenDemoMode && (
              <button
                type="button"
                onClick={onOpenDemoMode}
                className="px-4 py-2 text-xs font-mono font-bold bg-[#3b82f6] hover:bg-[#2563eb] text-white rounded-full transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Open 8-Scenario Demo Mode
              </button>
            )}
          </div>
        </div>
      </section>
    );
  }

  const { analysis, urlInspections, analyzedAt } = record;
  const verdictUI = getVerdictPresentation(analysis.verdict, analysis.confidence);
  const VerdictIcon = verdictUI.icon;
  const formattedTime = new Date(analyzedAt).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
  const confidenceUI = analysis.confidence
    ? getConfidencePresentation(analysis.confidence)
    : null;
  const evidenceUI = analysis.evidenceStrength
    ? getEvidencePresentation(analysis.evidenceStrength)
    : null;
  const psychologicalTactics = analysis.psychologicalTactics ?? [];
  const riskBreakdown = analysis.riskBreakdown ?? [];

  return (
    <section
      aria-label="Scam risk assessment report"
      className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 overflow-hidden"
    >
      {/* Verdict Header */}
      <div className={`p-6 border-b ${verdictUI.surfaceClass}`}>
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
          <div className="space-y-2 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <VerdictIcon className={`w-5 h-5 shrink-0 ${verdictUI.textClass}`} />
              <span
                className={`font-display text-lg font-extrabold tracking-tight ${verdictUI.textClass}`}
              >
                {verdictUI.label}
              </span>
              <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-white/[0.06] border border-white/10 text-[#f8f9fa]/80">
                {verdictUI.tierSubtitle}
              </span>
              <span aria-hidden="true" className="text-[#f8f9fa]/30">
                ·
              </span>
              <span className="font-mono text-xs uppercase tracking-wider text-[#f8f9fa]/80">
                {analysis.scamCategory}
              </span>
            </div>

            <p className="font-mono text-[11px] text-[#f8f9fa]/60">
              Impersonated entity: {analysis.impersonatedEntity || "None detected"}
              <span aria-hidden="true"> · </span>
              Analyzed at {formattedTime}
            </p>

            {(confidenceUI || evidenceUI || analysis.languageInfo) && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                {confidenceUI && (
                  <span
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border font-mono text-[11px] uppercase tracking-wider ${confidenceUI.badgeClass}`}
                    title="Model certainty based on available context (separate from threat severity)"
                  >
                    <Gauge className="w-3 h-3 shrink-0" />
                    <span>{confidenceUI.label}</span>
                  </span>
                )}
                {evidenceUI && (
                  <span
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border font-mono text-[11px] uppercase tracking-wider ${evidenceUI.badgeClass}`}
                    title="Strength of concrete observable indicators in the submission"
                  >
                    <FileSearch className="w-3 h-3 shrink-0" />
                    <span>{evidenceUI.label}</span>
                  </span>
                )}
                {analysis.languageInfo && (
                  <span
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border bg-white/5 border-white/15 text-[#f8f9fa]/85 font-mono text-[11px] uppercase tracking-wider"
                    title={`Detected scripts: ${analysis.languageInfo.scriptsObserved.join(", ")}`}
                  >
                    <Languages className="w-3 h-3 shrink-0 text-[#3b82f6]" />
                    <span>
                      {analysis.languageInfo.detectedLanguage}
                      {analysis.languageInfo.isMixedLanguage ? " · Mixed" : ""}
                    </span>
                  </span>
                )}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <div className="px-3 py-2 rounded-[4px] bg-[#0f1012]/60 border border-white/10 text-left sm:text-right">
              <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60">
                Threat Risk Score
              </div>
              <div
                className={`font-mono text-2xl font-bold tabular-nums ${verdictUI.textClass}`}
              >
                {analysis.riskScore}
                <span className="text-sm font-normal text-[#f8f9fa]/55"> / 100</span>
              </div>
            </div>
            {analysis.confidence && (
              <div
                className="px-3 py-2 rounded-[4px] bg-[#0f1012]/60 border border-white/10 text-left"
                title="How certain VerityCheck is based on context completeness (independent from severity)"
              >
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60">
                  Certainty
                </div>
                <div className="font-mono text-sm font-bold text-[#f8f9fa] mt-1">
                  {analysis.confidence}
                </div>
              </div>
            )}
            <button
              type="button"
              onClick={handleCopyReport}
              className="inline-flex items-center gap-1.5 px-3 py-2 font-mono text-xs uppercase text-[#f8f9fa]/85 bg-white/[0.06] border border-white/15 hover:bg-white/10 rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedSummary ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy Report</span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* Visual Score Bar */}
        <div className="mt-4 w-full h-1.5 bg-white/10 rounded-full overflow-hidden">
          <div
            className={`h-full transition-all duration-300 ${verdictUI.barClass}`}
            style={{ width: `${Math.max(4, Math.min(100, analysis.riskScore))}%` }}
          />
        </div>

        <p className="mt-4 text-sm text-[#f8f9fa]/90 leading-relaxed">
          {analysis.summary}
        </p>

        {/* Risk Score vs. Confidence Explanation */}
        {(analysis.riskScoreExplanation || analysis.confidenceReason) && (
          <div className="mt-4 p-3.5 rounded-[4px] bg-[#0f1012]/60 border border-white/10 space-y-2 text-xs">
            {analysis.riskScoreExplanation && (
              <p className="text-[#f8f9fa]/80 leading-relaxed">
                <span className="font-mono uppercase text-[10px] tracking-wider text-[#3b82f6] font-bold mr-2">
                  Why this score ({analysis.riskScore}/100):
                </span>
                {analysis.riskScoreExplanation}
              </p>
            )}
            {analysis.confidenceReason && (
              <p className="text-[#f8f9fa]/65 leading-relaxed">
                <span className="font-mono uppercase text-[10px] tracking-wider text-[#f8f9fa]/70 font-bold mr-2">
                  Model certainty ({analysis.confidence ?? "Medium"}):
                </span>
                {analysis.confidenceReason}
              </p>
            )}

            {riskBreakdown.length > 0 && (
              <div className="pt-1">
                <button
                  type="button"
                  aria-expanded={showRiskBreakdown}
                  onClick={() => setShowRiskBreakdown((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-[#3b82f6] hover:text-blue-400 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6] rounded"
                >
                  {showRiskBreakdown ? (
                    <>
                      <ChevronUp className="w-3.5 h-3.5" />
                      <span>Hide Risk Factor Breakdown</span>
                    </>
                  ) : (
                    <>
                      <ChevronDown className="w-3.5 h-3.5" />
                      <span>View Risk Factor Breakdown ({riskBreakdown.length})</span>
                    </>
                  )}
                </button>

                {showRiskBreakdown && (
                  <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {riskBreakdown.map((item, idx) => (
                      <div
                        key={idx}
                        className="p-2.5 rounded-[4px] bg-white/[0.03] border border-white/10"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-[#f8f9fa] text-xs">
                            {item.factor}
                          </span>
                          <span
                            className={`font-mono text-[11px] font-bold tabular-nums ${
                              item.points > 0
                                ? "text-red-400"
                                : item.points < 0
                                  ? "text-emerald-400"
                                  : "text-[#f8f9fa]/50"
                            }`}
                          >
                            {item.points > 0 ? `+${item.points}` : item.points}
                          </span>
                        </div>
                        <p className="mt-1 text-[11px] text-[#f8f9fa]/60 leading-relaxed">
                          {item.rationale}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        <p className="mt-3 font-mono text-xs text-[#f8f9fa]/65">
          {verdictUI.guidanceTone}
        </p>
      </div>

      {/* Report Body Sections */}
      <div className="divide-y divide-white/10">
        {/* Original vs. Translated Text Comparison */}
        {analysis.translatedSubmission && record.content && (
          <div className="p-6 space-y-3 bg-white/[0.015]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Languages className="w-4 h-4 text-[#3b82f6]" />
                <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                  Original &amp; Translated Text Comparison
                </h2>
              </div>
              {analysis.languageInfo && (
                <span className="font-mono text-[11px] text-[#f8f9fa]/55">
                  Source: {analysis.languageInfo.detectedLanguage} (
                  {analysis.languageInfo.confidence} confidence)
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              <div className="p-3.5 rounded-[4px] bg-white/[0.03] border border-white/10 space-y-1.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/55 font-bold">
                  Original Submission
                </div>
                <p className="text-xs text-[#f8f9fa]/90 leading-relaxed whitespace-pre-wrap break-words">
                  {record.content}
                </p>
              </div>
              <div className="p-3.5 rounded-[4px] bg-blue-500/[0.06] border border-blue-500/20 space-y-1.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-blue-300 font-bold">
                  Translated Explanation View
                </div>
                <p className="text-xs text-[#f8f9fa]/90 leading-relaxed whitespace-pre-wrap break-words">
                  {analysis.translatedSubmission}
                </p>
              </div>
            </div>

            {analysis.translationCaveat && (
              <p className="text-[11px] text-amber-200/80 leading-relaxed">
                {analysis.translationCaveat}
              </p>
            )}
          </div>
        )}

        {/* Highlighted Evidence Preview */}
        {hasInlineHighlights && (
          <div className="p-6">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                Flagged Phrases in Context
              </h2>
              <span className="font-mono text-[11px] text-[#f8f9fa]/55">
                Click any highlighted phrase to inspect why it triggered suspicion
              </span>
            </div>
            <div className="p-4 rounded-[4px] bg-white/[0.03] border border-white/10 text-sm text-[#f8f9fa]/90 leading-relaxed whitespace-pre-wrap break-words">
              {highlightedSegments.map((seg, idx) =>
                seg.highlight ? (
                  <button
                    key={idx}
                    type="button"
                    aria-label={`Inspect flagged phrase: ${seg.text}`}
                    onClick={() =>
                      setActiveHighlight(
                        activeHighlight?.excerpt === seg.highlight?.excerpt &&
                          activeHighlight?.title === seg.highlight?.title
                          ? null
                          : seg.highlight
                      )
                    }
                    className={`inline text-left rounded-[2px] px-1 py-0.5 underline decoration-2 cursor-pointer transition-colors focus-visible:outline-2 focus-visible:outline-[#3b82f6] ${
                      seg.highlight.severity === "High"
                        ? "bg-red-500/20 text-red-200 decoration-red-400 hover:bg-red-500/30"
                        : seg.highlight.severity === "Medium"
                          ? "bg-amber-500/20 text-amber-200 decoration-amber-400 hover:bg-amber-500/30"
                          : "bg-blue-500/20 text-blue-200 decoration-blue-400 hover:bg-blue-500/30"
                    }`}
                  >
                    {seg.text}
                  </button>
                ) : (
                  <React.Fragment key={idx}>{seg.text}</React.Fragment>
                )
              )}
            </div>
            {activeHighlight && (
              <div className="mt-2.5 text-xs text-[#f8f9fa]/85 bg-white/[0.04] border border-white/15 rounded-[4px] px-3.5 py-3 space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-[#f8f9fa]">
                    {activeHighlight.title}
                  </span>
                  {activeHighlight.tactic && activeHighlight.tactic !== "None" && (
                    <span className="font-mono text-[10px] uppercase tracking-wider px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300">
                      Tactic: {activeHighlight.tactic}
                    </span>
                  )}
                </div>
                <p className="text-[#f8f9fa]/75 leading-relaxed">
                  {activeHighlight.explanation}
                </p>
              </div>
            )}
          </div>
        )}

        {/* Dedicated Email Forensics & Header Analysis */}
        {record.emailForensics && (
          <EmailForensicsPanel forensics={record.emailForensics} />
        )}

        {/* Dedicated Website Intelligence & URL Forensics */}
        <WebsiteIntelligencePanel urlInspections={urlInspections} />

        {/* Psychological Manipulation Indicators */}
        {psychologicalTactics.length > 0 && (
          <div className="p-6">
            <div className="flex items-center gap-2 mb-1">
              <Brain className="w-4 h-4 text-amber-400" />
              <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                Psychological Manipulation Detected ({psychologicalTactics.length})
              </h2>
            </div>
            <p className="text-xs text-[#f8f9fa]/55 mb-4">
              Emotional triggers and pressure techniques used to bypass careful checking.
            </p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              {psychologicalTactics.map((tactic, idx) => (
                <div
                  key={idx}
                  className="bg-white/[0.03] border border-white/10 rounded-[4px] p-4 space-y-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-[#f8f9fa]">
                      {tactic.technique}
                    </span>
                    <span
                      className={`font-mono text-[10px] uppercase tracking-wider px-2 py-0.5 rounded border ${
                        tactic.severity === "High"
                          ? "bg-red-500/10 border-red-500/30 text-red-400"
                          : tactic.severity === "Medium"
                            ? "bg-amber-500/10 border-amber-500/30 text-amber-400"
                            : "bg-white/5 border-white/15 text-[#f8f9fa]/65"
                      }`}
                    >
                      {tactic.severity}
                    </span>
                  </div>
                  {tactic.evidence && (
                    <div className="font-mono text-xs text-amber-200/90 bg-amber-500/10 border border-amber-500/20 rounded-[4px] px-2.5 py-1.5 break-words">
                      &ldquo;{tactic.evidence}&rdquo;
                    </div>
                  )}
                  <p className="text-xs text-[#f8f9fa]/70 leading-relaxed">
                    {tactic.explanation}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Red Flags Evidence Cards */}
        <div className="p-6">
          <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa] mb-4">
            Evidence &amp; Risk Indicators ({analysis.redFlags.length})
          </h2>

          {analysis.redFlags.length === 0 ? (
            <div className="space-y-2">
              <p className="text-sm text-[#f8f9fa]/75 leading-relaxed">
                No phishing, coercion, or fraudulent payment signals were identified in
                the submitted content.
              </p>
              <p className="text-xs text-[#f8f9fa]/50 leading-relaxed">
                Note: Absence of detected red flags does not guarantee a sender or website
                is 100% safe if important context (like full email headers or destination
                pages) was not included.
              </p>
            </div>
          ) : (
            <div className="space-y-3.5">
              {analysis.redFlags.map((flag, idx) => (
                <div
                  key={idx}
                  className={`bg-white/[0.03] border border-white/10 border-l-2 rounded-[4px] p-4 ${
                    flag.severity === "High"
                      ? "border-l-red-500"
                      : flag.severity === "Medium"
                        ? "border-l-amber-400"
                        : "border-l-blue-400"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-[#f8f9fa]">
                      {flag.title}
                    </h3>
                    <div className="flex flex-wrap items-center gap-2">
                      {flag.tactic && flag.tactic !== "None" && (
                        <span className="font-mono text-[10px] uppercase tracking-wider px-2 py-0.5 rounded bg-white/[0.05] border border-white/15 text-[#f8f9fa]/75">
                          {flag.tactic}
                        </span>
                      )}
                      <span
                        className={`font-mono text-[11px] uppercase ${
                          flag.severity === "High"
                            ? "text-red-400"
                            : flag.severity === "Medium"
                              ? "text-amber-400"
                              : "text-[#f8f9fa]/60"
                        }`}
                      >
                        {flag.category} · {flag.severity} Severity
                      </span>
                    </div>
                  </div>

                  {flag.excerpt && (
                    <div className="mt-2.5 space-y-1.5">
                      <div className="font-mono text-xs text-[#f8f9fa]/90 bg-[#0f1012] border border-white/10 rounded-[4px] px-3 py-2 break-words">
                        &ldquo;{flag.excerpt}&rdquo;
                      </div>
                      {flag.translatedExcerpt && (
                        <div className="text-xs text-blue-200/85 bg-blue-500/[0.06] border border-blue-500/20 rounded-[4px] px-3 py-1.5 break-words">
                          <span className="font-mono text-[10px] uppercase text-blue-300 mr-1.5">
                            Translation:
                          </span>
                          &ldquo;{flag.translatedExcerpt}&rdquo;
                        </div>
                      )}
                    </div>
                  )}

                  <p className="mt-2.5 text-sm text-[#f8f9fa]/70 leading-relaxed">
                    {flag.explanation}
                  </p>
                </div>
              ))}
            </div>
          )}

          {analysis.safetySignals.length > 0 && (
            <div className="mt-5 pt-4 border-t border-white/10">
              <h3 className="font-mono text-[11px] uppercase tracking-wider text-emerald-400 font-bold mb-2">
                Reassuring Signals Observed
              </h3>
              <ul className="space-y-1.5">
                {analysis.safetySignals.map((signal, idx) => (
                  <li
                    key={idx}
                    className="text-sm text-emerald-300 flex items-start gap-2"
                  >
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    <span>{signal}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        {/* Actionable Safety Guidance Checklist */}
        <div className="p-6">
          <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa] mb-1">
            Actionable Next Steps
          </h2>
          <p className="text-xs text-[#f8f9fa]/55 mb-4">
            Check off each step as you complete it to stay protected.
          </p>

          <div className="space-y-3">
            {analysis.actionSteps.map((step, idx) => {
              const key = `${record.id}-${idx}`;
              const isDone = Boolean(checkedSteps[key]);
              return (
                <label
                  key={key}
                  className={`flex items-start gap-3 p-3.5 rounded-[4px] border transition-colors cursor-pointer ${
                    isDone
                      ? "bg-white/[0.02] border-white/10 opacity-60"
                      : "bg-white/[0.03] border-white/10 hover:border-white/25"
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={isDone}
                    onChange={() => toggleStep(key)}
                    className="mt-0.5 h-4 w-4 rounded border-white/25 bg-[#0f1012] text-[#3b82f6] focus:ring-[#3b82f6] cursor-pointer"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span
                        className={`text-sm font-medium ${
                          isDone ? "line-through text-[#f8f9fa]/50" : "text-[#f8f9fa]"
                        }`}
                      >
                        {step.action}
                      </span>
                      <span
                        className={`font-mono text-[11px] uppercase ${
                          step.priority === "Immediate"
                            ? "text-red-400"
                            : step.priority === "Recommended"
                              ? "text-[#3b82f6]"
                              : "text-[#f8f9fa]/60"
                        }`}
                      >
                        {step.priority}
                      </span>
                    </div>
                    <p className="mt-1 text-sm text-[#f8f9fa]/65 leading-relaxed">
                      {step.detail}
                    </p>
                  </div>
                </label>
              );
            })}
          </div>

          {analysis.verificationChecklist.length > 0 && (
            <div className="mt-5 pt-4 border-t border-white/10">
              <h3 className="font-mono text-[11px] uppercase tracking-wider text-[#f8f9fa]/70 font-bold mb-2">
                Questions to Verify Independently
              </h3>
              <ul className="space-y-1.5 text-sm text-[#f8f9fa]/65">
                {analysis.verificationChecklist.map((question, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <HelpCircle className="w-4 h-4 text-[#f8f9fa]/40 shrink-0 mt-0.5" />
                    <span>{question}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {analysis.safeReplyDraft && (
            <div className="mt-5 pt-4 border-t border-white/10">
              <div className="flex items-center justify-between gap-2 mb-2">
                <h3 className="font-mono text-[11px] uppercase tracking-wider text-[#f8f9fa]/70 font-bold">
                  Suggested Safe Verification Reply
                </h3>
                <button
                  type="button"
                  onClick={() => handleCopySafeReply(analysis.safeReplyDraft)}
                  className="font-mono text-[11px] uppercase text-[#3b82f6] hover:text-blue-400 inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedReply ? (
                    <>
                      <Check className="w-3.5 h-3.5" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy draft</span>
                    </>
                  )}
                </button>
              </div>
              <p className="text-sm text-[#f8f9fa]/85 bg-white/[0.03] border border-white/10 rounded-[4px] p-3.5 leading-relaxed">
                {analysis.safeReplyDraft}
              </p>
            </div>
          )}
        </div>

        {/* Follow-up Safety Advisor */}
        <div className="p-6 bg-white/[0.02]">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                Need help deciding what to do next?
              </h2>
              <p className="mt-1 text-xs text-[#f8f9fa]/60">
                Ask a follow-up question tailored to this analysis—for example, if you already
                clicked a link, replied, or entered a password.
              </p>
            </div>
            {onOpenRecovery && (
              <button
                type="button"
                onClick={() =>
                  onOpenRecovery(
                    `${analysis.verdict} (${analysis.riskScore}/100) · ${analysis.scamCategory}: ${analysis.summary}`
                  )
                }
                className="px-3 py-1.5 font-mono text-[11px] uppercase font-bold text-amber-300 bg-amber-500/10 border border-amber-500/30 hover:bg-amber-500/20 rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Open Scam Recovery Assistant
              </button>
            )}
          </div>

          <div className="mt-3 flex flex-wrap gap-1.5">
            {[
              "I already clicked the link—what should I do?",
              "How do I verify this directly without using the message?",
              "Who should I report this scam to?",
            ].map((quickQ) => (
              <button
                key={quickQ}
                type="button"
                disabled={followUpLoading}
                onClick={() => handleAskFollowUp(quickQ)}
                className="px-2.5 py-1.5 text-xs font-medium text-[#f8f9fa]/80 bg-white/[0.04] border border-white/10 hover:bg-white/10 rounded-[4px] transition-colors cursor-pointer disabled:opacity-50"
              >
                {quickQ}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleAskFollowUp();
            }}
            className="mt-3 flex gap-2"
          >
            <input
              type="text"
              value={followUpInput}
              onChange={(e) => setFollowUpInput(e.target.value)}
              placeholder="Ask a specific follow-up question..."
              className="flex-1 px-3.5 py-2.5 text-sm bg-white/[0.03] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 focus:outline-none focus:border-[#3b82f6]"
            />
            <button
              type="submit"
              disabled={!followUpInput.trim() || followUpLoading}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 font-mono text-xs font-bold uppercase text-white bg-[#3b82f6] hover:bg-[#2563eb] disabled:bg-white/10 disabled:text-[#f8f9fa]/40 rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
            >
              <Send className="w-3.5 h-3.5" />
              <span>{followUpLoading ? "Checking..." : "Ask"}</span>
            </button>
          </form>

          {followUpError && (
            <p className="mt-2.5 text-xs text-red-400">{followUpError}</p>
          )}

          {followUpAnswer && (
            <div className="mt-4 bg-[#0f1012] border border-white/10 rounded-[4px] p-4 space-y-2">
              {followUpQuestionAsked && (
                <p className="font-mono text-[11px] text-[#f8f9fa]/55">
                  QUESTION: {followUpQuestionAsked}
                </p>
              )}
              <div className="text-sm text-[#f8f9fa]/85 leading-relaxed whitespace-pre-wrap">
                {followUpAnswer}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
