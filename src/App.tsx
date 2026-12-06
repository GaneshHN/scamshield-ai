import { Suspense, lazy, useEffect, useState } from "react";
import { Header, AppView } from "./components/Header";
import { SubmissionPanel } from "./components/SubmissionPanel";
import { AssessmentReport } from "./components/AssessmentReport";
import type { DemoQrPreset } from "./components/DemoModeView";
import type { DemoScenarioItem } from "./data/demoScenarios";
import type { QrScanResult } from "./types";

const DemoModeView = lazy(() =>
  import("./components/DemoModeView").then((m) => ({
    default: m.DemoModeView,
  }))
);
const TacticsLibrary = lazy(() =>
  import("./components/TacticsLibrary").then((m) => ({
    default: m.TacticsLibrary,
  }))
);
const HistoryView = lazy(() =>
  import("./components/HistoryView").then((m) => ({ default: m.HistoryView }))
);
const RecoveryAssistant = lazy(() =>
  import("./components/RecoveryAssistant").then((m) => ({
    default: m.RecoveryAssistant,
  }))
);
const QrScannerView = lazy(() =>
  import("./components/QrScannerView").then((m) => ({
    default: m.QrScannerView,
  }))
);
const ScamIntelligenceDashboard = lazy(() =>
  import("./components/ScamIntelligenceDashboard").then((m) => ({
    default: m.ScamIntelligenceDashboard,
  }))
);

function ViewLoadingFallback() {
  return (
    <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/80 p-8 animate-pulse space-y-3">
      <div className="h-4 w-36 bg-white/10 rounded" />
      <div className="h-7 w-72 bg-white/10 rounded" />
      <div className="h-24 w-full bg-white/5 rounded" />
    </div>
  );
}
import {
  AnalysisRecord,
  EmailForensicInput,
  InputChannel,
  InputLanguagePreference,
  SampleScenario,
  ScamAnalysis,
  EmailForensicReport,
  SupportedLanguageCode,
  UrlInspection,
} from "./types";
import { parseApiJson } from "./utils/api";

const STORAGE_KEY = "veritycheck_history_v1";
const ACTIONS_STORAGE_KEY = "veritycheck_completed_actions_v1";

interface UploadedImage {
  mimeType: string;
  data: string;
  previewUrl: string;
  name: string;
}

/** Loads persisted analysis records from browser localStorage with safe fallback. */
function loadSavedHistory(): AnalysisRecord[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function loadCompletedActions(): Record<string, boolean> {
  try {
    const raw = localStorage.getItem(ACTIONS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, boolean>)
      : {};
  } catch {
    return {};
  }
}

/**
 * Root workspace component orchestrating the Analyzer split-pane,
 * Scam Tactics educational library, and browser-local check history.
 */
export default function App() {
  const [activeView, setActiveView] = useState<AppView>("analyzer");

  const [channel, setChannel] = useState<InputChannel>("message");
  const [content, setContent] = useState("");
  const [senderInfo, setSenderInfo] = useState("");
  const [subject, setSubject] = useState("");
  const [image, setImage] = useState<UploadedImage | null>(null);
  const [emailMeta, setEmailMeta] = useState<EmailForensicInput>({});
  const [inputLanguage, setInputLanguage] =
    useState<InputLanguagePreference>("auto");
  const [explanationLanguage, setExplanationLanguage] =
    useState<SupportedLanguageCode>("en");

  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [activeRecord, setActiveRecord] = useState<AnalysisRecord | null>(null);
  const [history, setHistory] = useState<AnalysisRecord[]>(loadSavedHistory);
  const [completedActionKeys, setCompletedActionKeys] = useState<
    Record<string, boolean>
  >(loadCompletedActions);
  const [recoveryContextSummary, setRecoveryContextSummary] = useState("");
  const [demoQrState, setDemoQrState] = useState<{
    key: number;
    preset: DemoQrPreset | null;
    result: QrScanResult | null;
  }>({ key: 0, preset: null, result: null });

  // Persist the 30 most recent checks locally; Base64 screenshots are excluded from records to stay within quota.
  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(history.slice(0, 30)));
    } catch {
      // Ignore storage quota errors
    }
  }, [history]);

  useEffect(() => {
    try {
      localStorage.setItem(
        ACTIONS_STORAGE_KEY,
        JSON.stringify(completedActionKeys)
      );
    } catch {
      // Ignore storage quota errors
    }
  }, [completedActionKeys]);

  /** Clears the current submission form without discarding the displayed report. */
  const handleClear = () => {
    setContent("");
    setSenderInfo("");
    setSubject("");
    setImage(null);
    setEmailMeta({});
    setErrorMessage(null);
  };

  /** Resets both form inputs and the active report for a fresh check. */
  const handleNewCheck = () => {
    handleClear();
    setActiveRecord(null);
    setRecoveryContextSummary("");
    setActiveView("analyzer");
  };

  /** Populates the analyzer form with a built-in example scenario. */
  const handleLoadScenario = (scenario: SampleScenario) => {
    setActiveView("analyzer");
    setChannel(scenario.channel);
    setContent(scenario.content);
    setSenderInfo(scenario.senderInfo ?? "");
    setSubject(scenario.subject ?? "");
    setImage(null);
    setEmailMeta({});
    setErrorMessage(null);
  };

  /** Loads a scenario from Hackathon Demo Mode into the main Analyzer (and optional live result). */
  const handleLoadDemoIntoAnalyzer = (
    scenario: DemoScenarioItem,
    existingRecord?: AnalysisRecord | null
  ) => {
    setChannel(scenario.channel);
    setContent(scenario.content);
    setSenderInfo(scenario.senderInfo ?? "");
    setSubject(scenario.subject ?? "");
    setInputLanguage(scenario.inputLanguage ?? "auto");
    setExplanationLanguage(scenario.explanationLanguage ?? "en");
    setImage(null);
    setEmailMeta({});
    setErrorMessage(null);
    setActiveRecord(existingRecord ?? null);
    setActiveView("analyzer");
  };

  /** Loads a demonstration QR fixture (and optional live scan result) into the QR Scanner. */
  const handleLoadDemoIntoQrScanner = (
    preset: DemoQrPreset,
    result?: QrScanResult | null
  ) => {
    setDemoQrState((prev) => ({
      key: prev.key + 1,
      preset,
      result: result ?? null,
    }));
    setActiveView("qr");
  };

  /** Submits the current payload (and optional screenshot) to POST /api/analyze. */
  const handleAnalyze = async () => {
    const hasEmailPayload = Boolean(
      channel === "email" &&
        (emailMeta.rawEmailSource?.trim() ||
          emailMeta.rawHeaders?.trim() ||
          emailMeta.senderAddress?.trim() ||
          (emailMeta.attachments?.length ?? 0) > 0)
    );
    if (!content.trim() && !image && !hasEmailPayload) {
      setErrorMessage(
        "Please enter a message, URL, email, or upload a screenshot."
      );
      return;
    }

    setIsAnalyzing(true);
    setErrorMessage(null);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          channel,
          content,
          senderInfo,
          subject,
          emailMeta: channel === "email" ? emailMeta : undefined,
          inputLanguage,
          explanationLanguage,
          image: image
            ? {
                mimeType: image.mimeType,
                data: image.data,
              }
            : undefined,
        }),
      });

      const payload = await parseApiJson<{
        analysis: ScamAnalysis;
        urlInspections?: UrlInspection[];
        emailForensics?: EmailForensicReport;
        analyzedAt?: string;
      }>(response, "Analysis failed. Please try again.");

      const newRecord: AnalysisRecord = {
        id:
          typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
            ? crypto.randomUUID()
            : `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        channel,
        content:
          content ||
          (payload.emailForensics?.extractedBodyPreview
            ? payload.emailForensics.extractedBodyPreview
            : ""),
        senderInfo:
          senderInfo ||
          (payload.emailForensics?.senderIdentity?.senderAddress &&
          payload.emailForensics.senderIdentity.senderAddress !== "(not provided)"
            ? payload.emailForensics.senderIdentity.senderAddress
            : undefined),
        subject:
          subject || payload.emailForensics?.extractedSubject || undefined,
        hasScreenshot: Boolean(image),
        analysis: payload.analysis,
        urlInspections: payload.urlInspections ?? [],
        emailForensics: payload.emailForensics,
        analyzedAt: payload.analyzedAt ?? new Date().toISOString(),
      };

      setActiveRecord(newRecord);
      setHistory((prev) => [newRecord, ...prev].slice(0, 30));
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : "Unable to complete analysis right now."
      );
    } finally {
      setIsAnalyzing(false);
    }
  };

  /** Reopens a saved history item in the Analyzer (note: screenshot previews are not persisted). */
  const handleOpenHistoryRecord = (record: AnalysisRecord) => {
    setChannel(record.channel);
    setContent(record.content);
    setSenderInfo(record.senderInfo ?? "");
    setSubject(record.subject ?? "");
    setEmailMeta({});
    setImage(null);
    setErrorMessage(null);
    setActiveRecord(record);
    setActiveView("analyzer");
  };

  /** Deletes a single history entry and clears the report pane if it was active. */
  const handleDeleteHistoryRecord = (id: string) => {
    setHistory((prev) => prev.filter((item) => item.id !== id));
    if (activeRecord?.id === id) {
      setActiveRecord(null);
    }
  };

  /** Opens the Scam Recovery Assistant, optionally linked to an analyzed assessment summary. */
  const handleOpenRecovery = (summary = "") => {
    setRecoveryContextSummary(summary);
    setActiveView("recovery");
  };

  /** Removes all locally stored analysis history. */
  const handleClearHistory = () => {
    setHistory([]);
    setCompletedActionKeys({});
  };

  /** Persists interactive action-step completion toggles for analytics tracking. */
  const handleToggleActionKey = (key: string) => {
    setCompletedActionKeys((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div className="min-h-screen lg:h-screen lg:overflow-hidden flex flex-col bg-[#0f1012] text-[#f8f9fa]">
      <a
        href="#main-workspace"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2 focus:bg-[#3b82f6] focus:text-white focus:font-mono focus:text-xs focus:rounded"
      >
        Skip to main workspace
      </a>
      <Header
        activeView={activeView}
        onSelectView={setActiveView}
        onNewCheck={handleNewCheck}
        historyCount={history.length}
      />

      {activeView === "analyzer" && (
        <main
          id="main-workspace"
          className="flex-1 grid grid-cols-1 lg:grid-cols-[480px_1fr] lg:overflow-hidden"
        >
          <div className="border-b lg:border-b-0 lg:border-r border-white/10 lg:overflow-y-auto p-6 sm:p-8 lg:p-10 bg-[#0f1012]">
            <SubmissionPanel
              channel={channel}
              onChannelChange={setChannel}
              content={content}
              onContentChange={setContent}
              senderInfo={senderInfo}
              onSenderInfoChange={setSenderInfo}
              subject={subject}
              onSubjectChange={setSubject}
              image={image}
              onImageChange={setImage}
              emailMeta={emailMeta}
              onEmailMetaChange={setEmailMeta}
              inputLanguage={inputLanguage}
              onInputLanguageChange={setInputLanguage}
              explanationLanguage={explanationLanguage}
              onExplanationLanguageChange={setExplanationLanguage}
              onLoadScenario={handleLoadScenario}
              onSubmit={handleAnalyze}
              onClear={handleClear}
              isAnalyzing={isAnalyzing}
              errorMessage={errorMessage}
            />
          </div>

          <div
            className="lg:overflow-y-auto p-6 sm:p-8 lg:p-10"
            style={{
              background: "linear-gradient(180deg, #16181b 0%, #0f1012 100%)",
            }}
          >
            <AssessmentReport
              key={activeRecord?.id ?? "empty"}
              record={activeRecord}
              isAnalyzing={isAnalyzing}
              onLoadScenario={handleLoadScenario}
              onOpenDemoMode={() => setActiveView("demo")}
              onOpenRecovery={handleOpenRecovery}
              completedActionKeys={completedActionKeys}
              onToggleActionKey={handleToggleActionKey}
            />
          </div>
        </main>
      )}

      {activeView === "demo" && (
        <main
          id="main-workspace"
          className="flex-1 lg:overflow-y-auto p-6 sm:p-8 lg:p-10"
          style={{
            background: "linear-gradient(180deg, #16181b 0%, #0f1012 100%)",
          }}
        >
          <div className="max-w-[1280px] mx-auto">
            <Suspense fallback={<ViewLoadingFallback />}>
              <DemoModeView
                onLoadIntoAnalyzer={handleLoadDemoIntoAnalyzer}
                onLoadIntoQrScanner={handleLoadDemoIntoQrScanner}
                onRecordCreated={(rec) =>
                  setHistory((prev) => [rec, ...prev].slice(0, 30))
                }
              />
            </Suspense>
          </div>
        </main>
      )}

      {activeView === "qr" && (
        <main
          id="main-workspace"
          className="flex-1 lg:overflow-y-auto p-6 sm:p-8 lg:p-10"
          style={{
            background: "linear-gradient(180deg, #16181b 0%, #0f1012 100%)",
          }}
        >
          <div className="max-w-[1280px] mx-auto">
            <Suspense fallback={<ViewLoadingFallback />}>
              <QrScannerView
                key={demoQrState.key}
                initialQrImage={demoQrState.preset}
                initialScanResult={demoQrState.result}
              />
            </Suspense>
          </div>
        </main>
      )}

      {activeView === "recovery" && (
        <main
          id="main-workspace"
          className="flex-1 lg:overflow-y-auto p-6 sm:p-8 lg:p-10"
          style={{
            background: "linear-gradient(180deg, #16181b 0%, #0f1012 100%)",
          }}
        >
          <div className="max-w-[1280px] mx-auto">
            <Suspense fallback={<ViewLoadingFallback />}>
              <RecoveryAssistant initialContextSummary={recoveryContextSummary} />
            </Suspense>
          </div>
        </main>
      )}

      {activeView === "intelligence" && (
        <main
          id="main-workspace"
          className="flex-1 lg:overflow-y-auto p-6 sm:p-8 lg:p-10"
          style={{
            background: "linear-gradient(180deg, #16181b 0%, #0f1012 100%)",
          }}
        >
          <div className="max-w-[1280px] mx-auto">
            <Suspense fallback={<ViewLoadingFallback />}>
              <ScamIntelligenceDashboard
                records={history}
                completedActionKeys={completedActionKeys}
                onOpenRecord={handleOpenHistoryRecord}
                onStartCheck={() => setActiveView("analyzer")}
                onTestScenario={handleLoadScenario}
              />
            </Suspense>
          </div>
        </main>
      )}

      {activeView === "tactics" && (
        <main
          id="main-workspace"
          className="flex-1 lg:overflow-y-auto p-6 sm:p-8 lg:p-10"
          style={{
            background: "linear-gradient(180deg, #16181b 0%, #0f1012 100%)",
          }}
        >
          <div className="max-w-[1200px] mx-auto">
            <Suspense fallback={<ViewLoadingFallback />}>
              <TacticsLibrary onTestScenario={handleLoadScenario} />
            </Suspense>
          </div>
        </main>
      )}

      {activeView === "history" && (
        <main
          id="main-workspace"
          className="flex-1 lg:overflow-y-auto p-6 sm:p-8 lg:p-10"
          style={{
            background: "linear-gradient(180deg, #16181b 0%, #0f1012 100%)",
          }}
        >
          <div className="max-w-[1200px] mx-auto">
            <Suspense fallback={<ViewLoadingFallback />}>
              <HistoryView
                records={history}
                onOpenRecord={handleOpenHistoryRecord}
                onDeleteRecord={handleDeleteHistoryRecord}
                onClearHistory={handleClearHistory}
                onStartCheck={() => setActiveView("analyzer")}
                onOpenDemoMode={() => setActiveView("demo")}
              />
            </Suspense>
          </div>
        </main>
      )}

      <footer className="shrink-0 border-t border-white/10 bg-[#0f1012] px-4 sm:px-6 lg:px-8 py-3.5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 font-mono text-[11px] uppercase tracking-wider text-[#f8f9fa]/55">
        <span>VERITYCHECK ADVISORY · ALWAYS VERIFY DIRECTLY</span>
        <span>LOCAL BROWSER HISTORY ONLY · LINKS REMAIN UNOPENED</span>
      </footer>
    </div>
  );
}
