import React, { useMemo, useState } from "react";
import {
  Play,
  ArrowRight,
  ShieldAlert,
  AlertTriangle,
  ShieldCheck,
  Shield,
  CheckCircle2,
  QrCode,
  Sparkles,
  RefreshCw,
  Info,
} from "lucide-react";
import type {
  AnalysisRecord,
  QrScanResult,
  RiskVerdict,
  ScamAnalysis,
  EmailForensicReport,
  UrlInspection,
} from "../types";
import {
  DEMO_CATEGORIES,
  HACKATHON_DEMO_SCENARIOS,
  type DemoCategory,
  type DemoScenarioItem,
} from "../data/demoScenarios";
import { parseApiJson } from "../utils/api";

export interface DemoQrPreset {
  mimeType: string;
  data: string;
  previewUrl: string;
  name: string;
  width: number;
  height: number;
  sizeBytes: number;
}

interface DemoModeViewProps {
  onLoadIntoAnalyzer: (
    scenario: DemoScenarioItem,
    existingRecord?: AnalysisRecord | null
  ) => void;
  onLoadIntoQrScanner: (preset: DemoQrPreset, result?: QrScanResult | null) => void;
  onRecordCreated?: (record: AnalysisRecord) => void;
}

function getVerdictBadge(verdict: RiskVerdict) {
  switch (verdict) {
    case "High Risk":
      return {
        icon: ShieldAlert,
        cls: "bg-red-500/15 border-red-500/35 text-red-400",
      };
    case "Suspicious":
      return {
        icon: AlertTriangle,
        cls: "bg-amber-500/15 border-amber-500/35 text-amber-400",
      };
    case "Low Risk":
      return {
        icon: Shield,
        cls: "bg-blue-500/15 border-blue-500/35 text-blue-400",
      };
    case "Safe":
    default:
      return {
        icon: ShieldCheck,
        cls: "bg-emerald-500/15 border-emerald-500/35 text-emerald-400",
      };
  }
}

const GUIDED_STEPS = [
  "1. Introduce Scenario",
  "2. Load Sample",
  "3. Run Live Engine",
  "4. Risk Indicators",
  "5. Recommended Actions",
  "6. Why VerityCheck",
];

/**
 * Interactive Hackathon Demo Mode workspace.
 * Organizes 8 synthetic scenarios across categories, executes the live VerityCheck
 * pipeline (/api/analyze, /api/inspect-url, or /api/scan-qr with zero hardcoded
 * AI verdicts), and offers an optional 6-step guided walkthrough for judges.
 */
export const DemoModeView: React.FC<DemoModeViewProps> = ({
  onLoadIntoAnalyzer,
  onLoadIntoQrScanner,
  onRecordCreated,
}) => {
  const [selectedCategory, setSelectedCategory] = useState<DemoCategory>("All");
  const [activeScenario, setActiveScenario] = useState<DemoScenarioItem>(
    HACKATHON_DEMO_SCENARIOS[0]
  );
  const [guidedStep, setGuidedStep] = useState<number>(1);
  const [isLoadedInWalkthrough, setIsLoadedInWalkthrough] = useState(false);

  const [isRunning, setIsRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [liveRecord, setLiveRecord] = useState<AnalysisRecord | null>(null);
  const [liveQrResult, setLiveQrResult] = useState<QrScanResult | null>(null);
  const [liveQrPreset, setLiveQrPreset] = useState<DemoQrPreset | null>(null);
  const [liveUrlReport, setLiveUrlReport] = useState<UrlInspection | null>(null);

  const filteredScenarios = useMemo(() => {
    if (selectedCategory === "All") return HACKATHON_DEMO_SCENARIOS;
    return HACKATHON_DEMO_SCENARIOS.filter((s) => s.category === selectedCategory);
  }, [selectedCategory]);

  const selectScenarioForWalkthrough = (scenario: DemoScenarioItem) => {
    setActiveScenario(scenario);
    setGuidedStep(1);
    setIsLoadedInWalkthrough(false);
    setRunError(null);
    setLiveRecord(null);
    setLiveQrResult(null);
    setLiveQrPreset(null);
    setLiveUrlReport(null);
  };

  const handleLoadStepTwo = async () => {
    setIsLoadedInWalkthrough(true);
    setGuidedStep(2);
    setRunError(null);
    if (activeScenario.targetTool === "qr") {
      try {
        const resp = await fetch("/api/demo/qr-sample");
        const sample = await parseApiJson<{
          mimeType: string;
          data: string;
          name: string;
          width: number;
          height: number;
          sizeBytes: number;
        }>(resp, "Unable to generate demonstration QR image.");
        setLiveQrPreset({
          ...sample,
          previewUrl: `data:${sample.mimeType};base64,${sample.data}`,
        });
      } catch (err) {
        setRunError(
          err instanceof Error
            ? err.message
            : "Unable to load demonstration QR sample."
        );
      }
    }
  };

  /** Runs the active demonstration scenario through the REAL backend endpoint. */
  const handleRunLivePipeline = async () => {
    setIsRunning(true);
    setRunError(null);
    setGuidedStep(3);
    setIsLoadedInWalkthrough(true);

    try {
      if (activeScenario.targetTool === "qr") {
        let preset = liveQrPreset;
        if (!preset) {
          const sampleResp = await fetch("/api/demo/qr-sample");
          const sample = await parseApiJson<{
            mimeType: string;
            data: string;
            name: string;
            width: number;
            height: number;
            sizeBytes: number;
          }>(sampleResp, "Unable to generate demonstration QR image.");
          preset = {
            ...sample,
            previewUrl: `data:${sample.mimeType};base64,${sample.data}`,
          };
          setLiveQrPreset(preset);
        }

        const scanResp = await fetch("/api/scan-qr", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            live: false,
            image: { mimeType: preset.mimeType, data: preset.data },
          }),
        });
        const qrData = await parseApiJson<QrScanResult>(
          scanResp,
          "Unable to scan demonstration QR image."
        );
        setLiveQrResult(qrData);
        setGuidedStep(4);
        return;
      }

      if (activeScenario.targetTool === "url") {
        // Also run deterministic URL forensics even if AI endpoint fails or is unconfigured
        const urlResp = await fetch("/api/inspect-url", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: activeScenario.content, live: false }),
        });
        const urlData = await parseApiJson<{ inspection: UrlInspection }>(
          urlResp,
          "Unable to inspect URL."
        );
        setLiveUrlReport(urlData.inspection);
      }

      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          channel: activeScenario.channel,
          content: activeScenario.content,
          senderInfo: activeScenario.senderInfo ?? "",
          subject: activeScenario.subject ?? "",
          inputLanguage: activeScenario.inputLanguage ?? "auto",
          explanationLanguage: activeScenario.explanationLanguage ?? "en",
        }),
      });
      const payload = await parseApiJson<{
        analysis: ScamAnalysis;
        urlInspections?: UrlInspection[];
        emailForensics?: EmailForensicReport;
        analyzedAt?: string;
      }>(resp, "Analysis failed.");

      const record: AnalysisRecord = {
        id:
          typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
            ? crypto.randomUUID()
            : `demo-${Date.now()}`,
        channel: activeScenario.channel,
        content: activeScenario.content,
        senderInfo: activeScenario.senderInfo,
        subject: activeScenario.subject,
        analysis: payload.analysis,
        urlInspections: payload.urlInspections ?? [],
        emailForensics: payload.emailForensics,
        analyzedAt: payload.analyzedAt ?? new Date().toISOString(),
      };
      setLiveRecord(record);
      onRecordCreated?.(record);
      setGuidedStep(4);
    } catch (err) {
      setRunError(
        err instanceof Error
          ? err.message
          : "Live analysis request failed. Check server/API configuration."
      );
    } finally {
      setIsRunning(false);
    }
  };

  const handleOpenInWorkspace = async (scenario: DemoScenarioItem) => {
    if (scenario.targetTool === "qr") {
      try {
        const resp = await fetch("/api/demo/qr-sample");
        const sample = await parseApiJson<{
          mimeType: string;
          data: string;
          name: string;
          width: number;
          height: number;
          sizeBytes: number;
        }>(resp, "Unable to generate demonstration QR image.");
        onLoadIntoQrScanner(
          {
            ...sample,
            previewUrl: `data:${sample.mimeType};base64,${sample.data}`,
          },
          scenario.id === activeScenario.id ? liveQrResult : null
        );
      } catch (err) {
        setRunError(
          err instanceof Error ? err.message : "Failed to load QR demo image."
        );
      }
      return;
    }

    onLoadIntoAnalyzer(
      scenario,
      scenario.id === activeScenario.id ? liveRecord : null
    );
  };

  const hasResult = Boolean(liveRecord || liveQrResult || liveUrlReport);

  return (
    <section aria-label="Interactive Hackathon Demo Mode" className="space-y-8">
      {/* Header Banner */}
      <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 p-6 sm:p-7 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-2">
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded bg-amber-500/15 border border-amber-500/35 font-mono text-[10px] uppercase tracking-[0.14em] text-amber-300 font-bold">
              <Sparkles className="w-3.5 h-3.5" />
              <span>Demonstration Data · Executes Live VerityCheck Pipeline</span>
            </div>
            <h1 className="font-display text-3xl sm:text-4xl font-extrabold tracking-[-0.04em] text-[#f8f9fa]">
              Interactive Hackathon Demo Mode
            </h1>
            <p className="text-sm text-[#f8f9fa]/70 max-w-3xl leading-relaxed">
              Explore 8 curated synthetic scenarios across banking phishing, fake jobs,
              payment links, legitimate controls, impersonation, multilingual messages,
              and UPI QR fraud. Running any scenario invokes VerityCheck&apos;s real
              backend engines—no predetermined AI results are faked.
            </p>
          </div>
        </div>

        {/* Category Filter Tabs */}
        <div className="flex items-center gap-1.5 flex-wrap pt-2">
          {DEMO_CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setSelectedCategory(cat)}
              className={`px-3 py-1.5 font-mono text-[11px] uppercase tracking-wider rounded-[4px] border transition-colors cursor-pointer ${
                selectedCategory === cat
                  ? "bg-[#3b82f6] border-[#3b82f6] text-white font-bold"
                  : "bg-white/[0.03] border-white/10 text-[#f8f9fa]/70 hover:text-[#f8f9fa] hover:border-white/25"
              }`}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* Split Layout: Scenario List + 6-Step Guided Walkthrough */}
      <div className="grid grid-cols-1 lg:grid-cols-[440px_1fr] gap-6 items-start">
        {/* Scenario Cards */}
        <div className="space-y-3">
          {filteredScenarios.map((scenario) => {
            const isSelected = scenario.id === activeScenario.id;
            return (
              <div
                key={scenario.id}
                className={`rounded-[6px] border p-4 transition-colors space-y-2.5 ${
                  isSelected
                    ? "bg-[#3b82f6]/10 border-[#3b82f6]/50"
                    : "bg-[#0f1012]/90 border-white/10 hover:border-white/25"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-[#3b82f6] font-bold">
                    {scenario.category}
                  </span>
                  <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-white/[0.06] border border-white/10 text-[#f8f9fa]/70">
                    {scenario.targetTool === "qr" ? "QR Scanner" : scenario.channel}
                  </span>
                </div>

                <h2 className="font-display text-base font-bold text-[#f8f9fa]">
                  {scenario.label}
                </h2>
                <p className="text-xs text-[#f8f9fa]/65 leading-relaxed">
                  {scenario.description}
                </p>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => selectScenarioForWalkthrough(scenario)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 font-mono text-[11px] uppercase font-bold bg-white/[0.08] hover:bg-white/15 border border-white/15 rounded-[4px] text-[#f8f9fa] cursor-pointer"
                  >
                    <Play className="w-3 h-3 text-[#3b82f6]" />
                    <span>Guided Walkthrough</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleOpenInWorkspace(scenario)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 font-mono text-[11px] uppercase text-[#3b82f6] hover:text-blue-400 cursor-pointer"
                  >
                    <span>
                      Load into {scenario.targetTool === "qr" ? "QR Scanner" : "Analyzer"}
                    </span>
                    <ArrowRight className="w-3 h-3" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        {/* Guided 6-Step Demo Panel */}
        <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 overflow-hidden">
          {/* Guided Flow Stepper Header */}
          <div className="p-4 sm:p-5 border-b border-white/10 bg-white/[0.02] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <span className="font-mono text-[10px] uppercase tracking-wider text-amber-300 font-bold">
                  Demonstration Mode · Interactive Walkthrough
                </span>
                <h2 className="font-display text-xl font-extrabold text-[#f8f9fa] mt-0.5">
                  {activeScenario.label}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => handleOpenInWorkspace(activeScenario)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 font-mono text-[11px] uppercase font-bold text-[#f8f9fa] bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] cursor-pointer"
              >
                <span>
                  Open in {activeScenario.targetTool === "qr" ? "QR Scanner" : "Analyzer"}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-1.5">
              {GUIDED_STEPS.map((label, idx) => {
                const stepNum = idx + 1;
                const enabled =
                  stepNum <= 3 || (stepNum >= 4 && hasResult);
                return (
                  <button
                    key={label}
                    type="button"
                    disabled={!enabled}
                    onClick={() => setGuidedStep(stepNum)}
                    className={`px-2 py-1.5 rounded-[4px] border font-mono text-[10px] text-left transition-colors ${
                      guidedStep === stepNum
                        ? "bg-[#3b82f6]/20 border-[#3b82f6] text-blue-200 font-bold"
                        : enabled
                          ? "bg-white/[0.03] border-white/10 text-[#f8f9fa]/75 hover:border-white/25 cursor-pointer"
                          : "bg-white/[0.01] border-white/5 text-[#f8f9fa]/30 cursor-not-allowed"
                    }`}
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="p-6 space-y-5">
            {/* Step 1: Introduce Scenario */}
            {guidedStep === 1 && (
              <div className="space-y-4">
                <div className="font-mono text-xs uppercase text-[#3b82f6] font-bold">
                  Step 1 of 6 · Scenario Overview (Demonstration Data)
                </div>
                <p className="text-sm text-[#f8f9fa]/85 leading-relaxed">
                  {activeScenario.scenarioIntro}
                </p>
                <div className="p-3.5 rounded-[4px] bg-white/[0.03] border border-white/10 text-xs text-[#f8f9fa]/70">
                  <strong className="text-[#f8f9fa]">Target Channel:</strong>{" "}
                  {activeScenario.targetTool === "qr"
                    ? "QR Code Image Scanner"
                    : activeScenario.channel.toUpperCase()}{" "}
                  · <strong className="text-[#f8f9fa]">Category:</strong>{" "}
                  {activeScenario.category}
                </div>
                <button
                  type="button"
                  onClick={handleLoadStepTwo}
                  className="inline-flex items-center gap-2 px-4 py-2.5 font-mono text-xs font-bold uppercase text-white bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] cursor-pointer"
                >
                  <span>Load Sample Content</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            )}

            {/* Step 2: Sample Content Preview */}
            {guidedStep === 2 && (
              <div className="space-y-4">
                <div className="font-mono text-xs uppercase text-[#3b82f6] font-bold">
                  Step 2 of 6 · Synthetic Demonstration Input Loaded
                </div>

                {activeScenario.senderInfo && (
                  <div className="font-mono text-xs text-[#f8f9fa]/75">
                    <span className="text-[#f8f9fa]/50 uppercase mr-2">Sender:</span>
                    {activeScenario.senderInfo}
                  </div>
                )}
                {activeScenario.subject && (
                  <div className="font-mono text-xs text-[#f8f9fa]/75">
                    <span className="text-[#f8f9fa]/50 uppercase mr-2">Subject:</span>
                    {activeScenario.subject}
                  </div>
                )}

                {activeScenario.targetTool === "qr" && liveQrPreset && (
                  <div className="flex flex-col sm:flex-row items-center gap-4 p-4 rounded-[4px] bg-white/[0.03] border border-white/10">
                    <div className="bg-white p-2 rounded shrink-0">
                      <img
                        src={liveQrPreset.previewUrl}
                        alt="Synthetic demonstration QR code"
                        className="w-32 h-32 object-contain"
                      />
                    </div>
                    <div className="text-xs text-[#f8f9fa]/80 space-y-1.5">
                      <div className="inline-flex items-center gap-1.5 font-mono text-amber-300 font-bold">
                        <QrCode className="w-3.5 h-3.5" />
                        <span>Synthetic UPI Payment QR Fixture</span>
                      </div>
                      <p className="font-mono text-[11px] break-all text-[#f8f9fa]/65">
                        {activeScenario.content}
                      </p>
                    </div>
                  </div>
                )}

                {activeScenario.targetTool !== "qr" && (
                  <pre className="p-4 rounded-[4px] bg-white/[0.03] border border-white/10 font-mono text-xs text-[#f8f9fa]/90 whitespace-pre-wrap break-words leading-relaxed">
                    {activeScenario.content}
                  </pre>
                )}

                <div className="flex flex-wrap gap-2.5">
                  <button
                    type="button"
                    disabled={isRunning}
                    onClick={handleRunLivePipeline}
                    className="inline-flex items-center gap-2 px-4 py-2.5 font-mono text-xs font-bold uppercase text-white bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] cursor-pointer"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>Run Live VerityCheck Analysis</span>
                  </button>
                </div>
              </div>
            )}

            {/* Step 3: Live Execution State */}
            {guidedStep === 3 && (
              <div className="space-y-4">
                <div className="font-mono text-xs uppercase text-[#3b82f6] font-bold">
                  Step 3 of 6 · Running Live Analysis Engine
                </div>
                {isRunning ? (
                  <div className="p-5 rounded-[4px] border border-white/10 bg-white/[0.02] space-y-3 animate-pulse">
                    <div className="font-mono text-xs text-[#f8f9fa]/80">
                      Submitting demonstration payload to live VerityCheck API...
                    </div>
                    <div className="h-4 w-3/4 bg-white/10 rounded" />
                    <div className="h-4 w-1/2 bg-white/10 rounded" />
                  </div>
                ) : runError ? (
                  <div className="space-y-3">
                    <div
                      role="alert"
                      className="p-4 rounded-[4px] border border-red-500/30 bg-red-500/10 text-xs text-red-200 space-y-2"
                    >
                      <div className="font-mono font-bold uppercase text-red-300">
                        Live AI Request Unsuccessful
                      </div>
                      <p>{runError}</p>
                      {liveUrlReport && (
                        <p className="text-blue-200 pt-1">
                          Note: Offline PSL URL inspection still succeeded (
                          <strong>{liveUrlReport.registeredDomain}</strong> ·{" "}
                          {liveUrlReport.verdict} {liveUrlReport.riskScore}/100).
                        </p>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-2.5">
                      <button
                        type="button"
                        onClick={handleRunLivePipeline}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 font-mono text-xs uppercase font-bold bg-[#3b82f6] text-white rounded-[4px] cursor-pointer"
                      >
                        <RefreshCw className="w-3.5 h-3.5" />
                        <span>Retry Live Run</span>
                      </button>
                      {liveUrlReport && (
                        <button
                          type="button"
                          onClick={() => setGuidedStep(4)}
                          className="px-3.5 py-2 font-mono text-xs uppercase bg-white/10 text-[#f8f9fa] rounded-[4px] cursor-pointer"
                        >
                          View Offline URL Forensics
                        </button>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="space-y-3">
                    <p className="text-sm text-[#f8f9fa]/75">
                      {isLoadedInWalkthrough
                        ? "Click below to execute the live VerityCheck backend on this sample."
                        : "Load and run this scenario to view live backend output."}
                    </p>
                    <button
                      type="button"
                      onClick={handleRunLivePipeline}
                      className="inline-flex items-center gap-2 px-4 py-2.5 font-mono text-xs font-bold uppercase text-white bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] cursor-pointer"
                    >
                      <Play className="w-3.5 h-3.5" />
                      <span>Run Live Analysis Now</span>
                    </button>
                  </div>
                )}
              </div>
            )}

            {/* Step 4: Live Risk Indicators */}
            {guidedStep === 4 && (
              <div className="space-y-4">
                <div className="font-mono text-xs uppercase text-[#3b82f6] font-bold">
                  Step 4 of 6 · Observed Risk Indicators (Live Output)
                </div>

                {liveRecord && (() => {
                  const badge = getVerdictBadge(liveRecord.analysis.verdict);
                  const BIcon = badge.icon;
                  return (
                    <div className="space-y-4">
                      <div
                        className={`p-4 rounded-[4px] border flex flex-wrap items-center justify-between gap-3 ${badge.cls}`}
                      >
                        <div className="flex items-center gap-2">
                          <BIcon className="w-5 h-5" />
                          <span className="font-display text-lg font-bold">
                            {liveRecord.analysis.verdict}
                          </span>
                          <span className="font-mono text-xs opacity-80">
                            · {liveRecord.analysis.scamCategory}
                          </span>
                        </div>
                        <div className="font-mono text-xs font-bold">
                          Risk {liveRecord.analysis.riskScore}/100 · Confidence:{" "}
                          {liveRecord.analysis.confidence ?? "Medium"}
                        </div>
                      </div>
                      <p className="text-sm text-[#f8f9fa]/85 leading-relaxed">
                        {liveRecord.analysis.summary}
                      </p>

                      {liveRecord.analysis.redFlags.length > 0 ? (
                        <div className="space-y-2">
                          {liveRecord.analysis.redFlags.map((flag, i) => (
                            <div
                              key={i}
                              className="p-3 rounded-[4px] bg-white/[0.03] border border-white/10 text-xs space-y-1"
                            >
                              <div className="font-semibold text-[#f8f9fa]">
                                [{flag.severity}] {flag.title}
                              </div>
                              {flag.excerpt && (
                                <div className="font-mono text-amber-300">
                                  &ldquo;{flag.excerpt}&rdquo;
                                </div>
                              )}
                              <p className="text-[#f8f9fa]/70">{flag.explanation}</p>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <div className="p-3 rounded-[4px] bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-200">
                          No deceptive indicators found. Observed safety signals:{" "}
                          {liveRecord.analysis.safetySignals.join("; ") ||
                            "Ordinary context."}
                        </div>
                      )}
                    </div>
                  );
                })()}

                {liveQrResult && (
                  <div className="space-y-3">
                    <div className="p-4 rounded-[4px] bg-red-500/10 border border-red-500/30 flex items-center justify-between text-sm">
                      <span className="font-bold text-red-300">
                        {liveQrResult.overallVerdict} · {liveQrResult.codesFound} QR Code
                        Decoded
                      </span>
                      <span className="font-mono font-bold text-red-400">
                        {liveQrResult.overallRiskScore}/100
                      </span>
                    </div>
                    {liveQrResult.findings[0]?.indicators.map((ind, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-[4px] bg-white/[0.03] border border-white/10 text-xs"
                      >
                        <strong className="text-[#f8f9fa]">
                          [{ind.severity}] {ind.label}:
                        </strong>{" "}
                        <span className="text-[#f8f9fa]/75">{ind.detail}</span>
                      </div>
                    ))}
                  </div>
                )}

                {!liveRecord && !liveQrResult && liveUrlReport && (
                  <div className="space-y-2">
                    <div className="p-3 rounded-[4px] bg-white/[0.03] border border-white/10 text-xs font-mono">
                      Registered Domain: {liveUrlReport.registeredDomain} · Verdict:{" "}
                      {liveUrlReport.verdict} ({liveUrlReport.riskScore}/100)
                    </div>
                    {(liveUrlReport.indicators ?? []).map((ind, idx) => (
                      <div
                        key={idx}
                        className="p-3 rounded-[4px] bg-white/[0.03] border border-white/10 text-xs"
                      >
                        <strong>{ind.label}:</strong> {ind.detail}
                      </div>
                    ))}
                  </div>
                )}

                <button
                  type="button"
                  onClick={() => setGuidedStep(5)}
                  className="inline-flex items-center gap-2 px-4 py-2.5 font-mono text-xs font-bold uppercase text-white bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] cursor-pointer"
                >
                  <span>Next: Recommended Actions</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            )}

            {/* Step 5: Recommended Actions */}
            {guidedStep === 5 && (
              <div className="space-y-4">
                <div className="font-mono text-xs uppercase text-[#3b82f6] font-bold">
                  Step 5 of 6 · Recommended Safety Guidance
                </div>

                {liveRecord && (
                  <div className="space-y-2.5">
                    {liveRecord.analysis.actionSteps.map((step, idx) => (
                      <div
                        key={idx}
                        className="p-3.5 rounded-[4px] bg-white/[0.03] border border-white/10 space-y-1 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-[#f8f9fa] flex items-center gap-1.5">
                            <CheckCircle2 className="w-3.5 h-3.5 text-[#3b82f6]" />
                            {step.action}
                          </span>
                          <span className="font-mono uppercase text-[10px] text-[#3b82f6]">
                            {step.priority}
                          </span>
                        </div>
                        <p className="text-[#f8f9fa]/70">{step.detail}</p>
                      </div>
                    ))}
                  </div>
                )}

                {liveQrResult && (
                  <ul className="space-y-2 text-xs text-[#f8f9fa]/80">
                    {(liveQrResult.findings[0]?.recommendations ?? []).map((r, i) => (
                      <li
                        key={i}
                        className="p-3 rounded-[4px] bg-white/[0.03] border border-white/10"
                      >
                        • {r}
                      </li>
                    ))}
                  </ul>
                )}

                {!liveRecord && !liveQrResult && liveUrlReport && (
                  <ul className="space-y-2 text-xs text-[#f8f9fa]/80">
                    {(liveUrlReport.recommendations ?? []).map((r, i) => (
                      <li
                        key={i}
                        className="p-3 rounded-[4px] bg-white/[0.03] border border-white/10"
                      >
                        • {r}
                      </li>
                    ))}
                  </ul>
                )}

                <button
                  type="button"
                  onClick={() => setGuidedStep(6)}
                  className="inline-flex items-center gap-2 px-4 py-2.5 font-mono text-xs font-bold uppercase text-white bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] cursor-pointer"
                >
                  <span>Next: Why VerityCheck Is Useful</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            )}

            {/* Step 6: Product Differentiator */}
            {guidedStep === 6 && (
              <div className="space-y-4">
                <div className="font-mono text-xs uppercase text-[#3b82f6] font-bold">
                  Step 6 of 6 · Engineering &amp; Trust Takeaway
                </div>
                <div className="p-4 rounded-[4px] bg-blue-500/10 border border-blue-500/25 flex items-start gap-3 text-sm text-blue-100 leading-relaxed">
                  <Info className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
                  <p>{activeScenario.keyLearningPoint}</p>
                </div>
                <div className="flex flex-wrap gap-2.5">
                  <button
                    type="button"
                    onClick={() => handleOpenInWorkspace(activeScenario)}
                    className="inline-flex items-center gap-1.5 px-4 py-2.5 font-mono text-xs font-bold uppercase text-white bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] cursor-pointer"
                  >
                    <span>
                      Inspect Full Report in{" "}
                      {activeScenario.targetTool === "qr" ? "QR Scanner" : "Analyzer"}
                    </span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => setGuidedStep(1)}
                    className="px-4 py-2.5 font-mono text-xs uppercase bg-white/[0.06] border border-white/15 text-[#f8f9fa] rounded-[4px] cursor-pointer"
                  >
                    Restart Scenario
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
