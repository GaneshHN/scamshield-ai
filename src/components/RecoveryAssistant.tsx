import React, { useMemo, useState } from "react";
import {
  LifeBuoy,
  ShieldAlert,
  AlertTriangle,
  Shield,
  Info,
  Check,
  Copy,
  ExternalLink,
  PhoneCall,
  HelpCircle,
  FileText,
  RotateCcw,
} from "lucide-react";
import type {
  IncidentInput,
  IncidentResponsePlan,
  IncidentSeverity,
  IncidentType,
} from "../types";
import {
  INCIDENT_OPTION_CARDS,
  formatIncidentSummaryReport,
} from "../utils/incidentReport";

interface RecoveryAssistantProps {
  initialContextSummary?: string;
}

const SHARED_INFO_OPTIONS = [
  "OTP / Verification Code",
  "Account Password",
  "Banking / Card / UPI Details",
  "Government ID / Personal Documents",
  "Remote Screen / Device Access",
  "None / Not Sure",
];

const TIME_SINCE_OPTIONS = [
  "Just now (under 15 minutes)",
  "Within the last hour",
  "Today (1 to 24 hours ago)",
  "1 to 3 days ago",
  "More than 3 days ago",
  "Not sure",
];

function getSeverityPresentation(severity: IncidentSeverity) {
  switch (severity) {
    case "Critical":
      return {
        icon: ShieldAlert,
        surfaceClass: "bg-red-500/10 border-red-500/30",
        textClass: "text-red-400",
        badgeClass: "bg-red-500/15 border-red-500/40 text-red-300",
      };
    case "High":
      return {
        icon: AlertTriangle,
        surfaceClass: "bg-amber-500/10 border-amber-500/30",
        textClass: "text-amber-400",
        badgeClass: "bg-amber-500/15 border-amber-500/40 text-amber-300",
      };
    case "Moderate":
      return {
        icon: Shield,
        surfaceClass: "bg-blue-500/10 border-blue-500/30",
        textClass: "text-blue-400",
        badgeClass: "bg-blue-500/15 border-blue-500/40 text-blue-300",
      };
    case "Informational":
    default:
      return {
        icon: Info,
        surfaceClass: "bg-emerald-500/10 border-emerald-500/30",
        textClass: "text-emerald-400",
        badgeClass: "bg-emerald-500/15 border-emerald-500/40 text-emerald-300",
      };
  }
}

/**
 * Calm, accessible emergency-response workspace ("Scam Recovery Assistant").
 * Collects incident context without requesting passwords/OTPs/PINs, generates a
 * prioritized harm-reduction checklist via POST /api/follow-up (mode: "incident"),
 * and lets users copy a secret-free incident summary report.
 */
export const RecoveryAssistant: React.FC<RecoveryAssistantProps> = ({
  initialContextSummary = "",
}) => {
  const [selectedTypes, setSelectedTypes] = useState<IncidentType[]>([]);
  const [description, setDescription] = useState("");
  const [timeSinceIncident, setTimeSinceIncident] = useState(
    TIME_SINCE_OPTIONS[0]
  );
  const [incidentDateTime, setIncidentDateTime] = useState("");
  const [sharedInfoTypes, setSharedInfoTypes] = useState<string[]>([]);
  const [moneyTransferred, setMoneyTransferred] = useState<
    "yes" | "no" | "unsure"
  >("no");
  const [stillHasAccountAccess, setStillHasAccountAccess] = useState<
    "yes" | "no" | "unsure"
  >("yes");
  const [attackerHasDeviceAccess, setAttackerHasDeviceAccess] = useState<
    "yes" | "no" | "unsure"
  >("no");
  const [countryRegion, setCountryRegion] = useState("India");
  const [actionsAlreadyTaken, setActionsAlreadyTaken] = useState("");

  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [plan, setPlan] = useState<IncidentResponsePlan | null>(null);
  const [completedSteps, setCompletedSteps] = useState<Record<string, boolean>>(
    {}
  );
  const [copiedReport, setCopiedReport] = useState(false);

  const toggleIncidentType = (id: IncidentType) => {
    setSelectedTypes((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const toggleSharedInfo = (label: string) => {
    setSharedInfoTypes((prev) =>
      prev.includes(label)
        ? prev.filter((item) => item !== label)
        : [...prev, label]
    );
  };

  const currentInput: IncidentInput = useMemo(
    () => ({
      incidentTypes:
        selectedTypes.length > 0 ? selectedTypes : ["unsure"],
      description,
      timeSinceIncident,
      sharedInfoTypes,
      moneyTransferred,
      stillHasAccountAccess,
      attackerHasDeviceAccess,
      countryRegion,
      actionsAlreadyTaken,
      relatedAssessmentSummary: initialContextSummary,
    }),
    [
      selectedTypes,
      description,
      timeSinceIncident,
      sharedInfoTypes,
      moneyTransferred,
      stillHasAccountAccess,
      attackerHasDeviceAccess,
      countryRegion,
      actionsAlreadyTaken,
      initialContextSummary,
    ]
  );

  const handleGeneratePlan = async () => {
    if (selectedTypes.length === 0 && !description.trim()) {
      setErrorMessage(
        "Select at least one option describing what happened, or write a brief description."
      );
      return;
    }

    setIsLoading(true);
    setErrorMessage(null);

    try {
      const response = await fetch("/api/follow-up", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "incident",
          incident: currentInput,
        }),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(
          payload.error || "Unable to generate recovery guidance right now."
        );
      }
      setPlan(payload.plan as IncidentResponsePlan);
      setCompletedSteps({});
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? err.message
          : "Unable to generate recovery plan right now."
      );
    } finally {
      setIsLoading(false);
    }
  };

  const handleReset = () => {
    setSelectedTypes([]);
    setDescription("");
    setSharedInfoTypes([]);
    setMoneyTransferred("no");
    setStillHasAccountAccess("yes");
    setAttackerHasDeviceAccess("no");
    setActionsAlreadyTaken("");
    setIncidentDateTime("");
    setPlan(null);
    setCompletedSteps({});
    setErrorMessage(null);
  };

  const incidentReportText = useMemo(() => {
    if (!plan) return "";
    return formatIncidentSummaryReport(
      currentInput,
      plan,
      completedSteps,
      incidentDateTime
    );
  }, [plan, currentInput, completedSteps, incidentDateTime]);

  const handleCopyIncidentReport = async () => {
    if (!incidentReportText) return;
    try {
      await navigator.clipboard.writeText(incidentReportText);
      setCopiedReport(true);
      setTimeout(() => setCopiedReport(false), 2000);
    } catch {
      // Clipboard unavailable
    }
  };

  const completedCount = plan
    ? plan.recoveryChecklist.filter((s) => completedSteps[s.id]).length
    : 0;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[500px_1fr] gap-8 items-start">
      {/* Left Intake Form */}
      <section
        aria-label="Describe what happened"
        className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 p-6 sm:p-7 space-y-6"
      >
        <div>
          <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-2">
            Calm Emergency Guidance
          </span>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold leading-[1.02] tracking-[-0.04em] text-[#f8f9fa]">
            Scam Recovery Assistant
          </h1>
          <p className="mt-2.5 text-sm text-[#f8f9fa]/70 leading-relaxed">
            Tell us what happened so we can give you calm, step-by-step containment
            actions. Never enter passwords, OTPs, PINs, or full card numbers here.
          </p>
        </div>

        {initialContextSummary && (
          <div className="p-3 rounded-[4px] bg-blue-500/10 border border-blue-500/25 text-xs text-blue-200 leading-relaxed">
            <span className="font-mono uppercase text-[10px] font-bold text-blue-300 block mb-1">
              Linked Check Context
            </span>
            {initialContextSummary}
          </div>
        )}

        {/* 10 Incident Scenario Multi-Select */}
        <div>
          <span className="font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/65 font-bold block mb-2.5">
            1. What happened? (Select all that apply)
          </span>
          <div className="space-y-2">
            {INCIDENT_OPTION_CARDS.map((option) => {
              const checked = selectedTypes.includes(option.id);
              return (
                <label
                  key={option.id}
                  className={`flex items-start gap-3 p-3 rounded-[4px] border cursor-pointer transition-colors ${
                    checked
                      ? "bg-[#3b82f6]/10 border-[#3b82f6]/50"
                      : "bg-white/[0.02] border-white/10 hover:border-white/25"
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleIncidentType(option.id)}
                    className="mt-0.5 h-4 w-4 rounded border-white/25 bg-[#0f1012] text-[#3b82f6] focus:ring-[#3b82f6] cursor-pointer"
                  />
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-[#f8f9fa]">
                      {option.label}
                    </div>
                    <div className="text-xs text-[#f8f9fa]/55 mt-0.5">
                      {option.hint}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        </div>

        {/* Context Questions */}
        <div className="space-y-4 pt-2 border-t border-white/10">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label
                htmlFor="time-since"
                className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-1.5"
              >
                When did this happen?
              </label>
              <select
                id="time-since"
                value={timeSinceIncident}
                onChange={(e) => setTimeSinceIncident(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#16181b] border border-white/15 rounded-[4px] text-[#f8f9fa] focus:outline-none focus:border-[#3b82f6]"
              >
                {TIME_SINCE_OPTIONS.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="incident-region"
                className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-1.5"
              >
                Country / Reporting Region
              </label>
              <select
                id="incident-region"
                value={countryRegion}
                onChange={(e) => setCountryRegion(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-[#16181b] border border-white/15 rounded-[4px] text-[#f8f9fa] focus:outline-none focus:border-[#3b82f6]"
              >
                <option value="India">India (1930 / cybercrime.gov.in)</option>
                <option value="United States">United States</option>
                <option value="Other / International">Other / International</option>
              </select>
            </div>
          </div>

          {/* Tri-state situational checks */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label
                htmlFor="money-transferred"
                className="block font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold mb-1"
              >
                Money sent?
              </label>
              <select
                id="money-transferred"
                value={moneyTransferred}
                onChange={(e) =>
                  setMoneyTransferred(e.target.value as "yes" | "no" | "unsure")
                }
                className="w-full px-2.5 py-2 text-xs bg-[#16181b] border border-white/15 rounded-[4px] text-[#f8f9fa]"
              >
                <option value="no">No</option>
                <option value="yes">Yes</option>
                <option value="unsure">Unsure</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="account-access"
                className="block font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold mb-1"
              >
                Account access?
              </label>
              <select
                id="account-access"
                value={stillHasAccountAccess}
                onChange={(e) =>
                  setStillHasAccountAccess(
                    e.target.value as "yes" | "no" | "unsure"
                  )
                }
                className="w-full px-2.5 py-2 text-xs bg-[#16181b] border border-white/15 rounded-[4px] text-[#f8f9fa]"
              >
                <option value="yes">Still have access</option>
                <option value="no">Locked out</option>
                <option value="unsure">Unsure</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="device-access"
                className="block font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold mb-1"
              >
                Device access?
              </label>
              <select
                id="device-access"
                value={attackerHasDeviceAccess}
                onChange={(e) =>
                  setAttackerHasDeviceAccess(
                    e.target.value as "yes" | "no" | "unsure"
                  )
                }
                className="w-full px-2.5 py-2 text-xs bg-[#16181b] border border-white/15 rounded-[4px] text-[#f8f9fa]"
              >
                <option value="no">No</option>
                <option value="yes">Possible / Yes</option>
                <option value="unsure">Unsure</option>
              </select>
            </div>
          </div>

          {/* Shared info chips */}
          <div>
            <span className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-2">
              Type of information potentially shared
            </span>
            <div className="flex flex-wrap gap-1.5">
              {SHARED_INFO_OPTIONS.map((info) => {
                const active = sharedInfoTypes.includes(info);
                return (
                  <button
                    key={info}
                    type="button"
                    onClick={() => toggleSharedInfo(info)}
                    className={`px-2.5 py-1 text-xs rounded-full border transition-colors cursor-pointer ${
                      active
                        ? "bg-[#3b82f6]/20 border-[#3b82f6]/50 text-blue-200 font-medium"
                        : "bg-white/[0.03] border-white/10 text-[#f8f9fa]/70 hover:text-[#f8f9fa]"
                    }`}
                  >
                    {info}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label
              htmlFor="incident-description"
              className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-1.5"
            >
              Describe what happened in your own words
            </label>
            <textarea
              id="incident-description"
              rows={4}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Example: A caller claiming to be from my bank asked me to install a support app and confirm a code..."
              className="w-full px-3.5 py-2.5 text-sm bg-white/[0.03] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 resize-y focus:outline-none focus:border-[#3b82f6]"
            />
            <p className="mt-1 text-[11px] text-[#f8f9fa]/50">
              Do not paste actual OTPs, PINs, passwords, or full card numbers.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="incident-datetime"
                className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-1.5"
              >
                Approx. Date/Time (for report)
              </label>
              <input
                id="incident-datetime"
                type="text"
                value={incidentDateTime}
                onChange={(e) => setIncidentDateTime(e.target.value)}
                placeholder="e.g. Today 11:15 AM"
                className="w-full px-3 py-2 text-xs bg-white/[0.03] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 focus:outline-none focus:border-[#3b82f6]"
              />
            </div>

            <div>
              <label
                htmlFor="actions-taken"
                className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-1.5"
              >
                Actions already taken
              </label>
              <input
                id="actions-taken"
                type="text"
                value={actionsAlreadyTaken}
                onChange={(e) => setActionsAlreadyTaken(e.target.value)}
                placeholder="e.g. Closed tab, called bank"
                className="w-full px-3 py-2 text-xs bg-white/[0.03] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 focus:outline-none focus:border-[#3b82f6]"
              />
            </div>
          </div>
        </div>

        {errorMessage && (
          <div
            role="alert"
            className="px-3.5 py-2.5 rounded-[4px] border border-red-500/30 bg-red-500/10 text-xs text-red-300"
          >
            {errorMessage}
          </div>
        )}

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            disabled={isLoading}
            onClick={handleGeneratePlan}
            className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-3 text-xs font-mono font-bold uppercase tracking-wider text-white bg-[#3b82f6] hover:bg-[#2563eb] disabled:bg-white/10 disabled:text-[#f8f9fa]/40 rounded-[4px] transition-colors cursor-pointer disabled:cursor-not-allowed"
          >
            <LifeBuoy className="w-4 h-4 shrink-0" />
            <span>
              {isLoading ? "Building Recovery Plan..." : "Get Recovery Steps"}
            </span>
          </button>

          {(selectedTypes.length > 0 || description || plan) && (
            <button
              type="button"
              disabled={isLoading}
              onClick={handleReset}
              className="inline-flex items-center gap-1.5 px-3.5 py-3 text-xs font-mono uppercase text-[#f8f9fa]/80 bg-white/[0.04] border border-white/10 hover:bg-white/10 rounded-[4px] cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset</span>
            </button>
          )}
        </div>
      </section>

      {/* Right Recovery Guidance Workspace */}
      <section aria-label="Incident recovery plan">
        {isLoading ? (
          <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 p-8 space-y-5 animate-pulse">
            <div className="h-5 w-44 bg-white/10 rounded" />
            <div className="h-8 w-80 max-w-full bg-white/10 rounded" />
            <div className="h-20 w-full bg-white/5 rounded" />
            <div className="h-16 w-full bg-white/5 rounded" />
            <div className="h-16 w-full bg-white/5 rounded" />
          </div>
        ) : !plan ? (
          <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/80 p-8 space-y-6">
            <div>
              <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-2">
                Step-by-Step Containment
              </span>
              <h2 className="font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-[#f8f9fa]">
                Take calm, ordered action right now
              </h2>
              <p className="mt-3 text-sm text-[#f8f9fa]/70 leading-relaxed max-w-2xl">
                Scam incidents are stressful, and scammers intentionally create panic.
                Select what happened on the left to generate a prioritized checklist,
                verified reporting helplines, and a secret-free incident summary you can
                share with your bank or authorities.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
              <div className="p-4 rounded-[4px] bg-white/[0.03] border border-white/10">
                <div className="font-mono text-xs font-bold text-[#f8f9fa] mb-1">
                  01. CONTAIN FIRST
                </div>
                <p className="text-xs text-[#f8f9fa]/65 leading-relaxed">
                  Pause communication, disconnect if remote screen control is suspected,
                  and contact your bank directly via the number on your card.
                </p>
              </div>
              <div className="p-4 rounded-[4px] bg-white/[0.03] border border-white/10">
                <div className="font-mono text-xs font-bold text-[#f8f9fa] mb-1">
                  02. PRESERVE EVIDENCE
                </div>
                <p className="text-xs text-[#f8f9fa]/65 leading-relaxed">
                  Keep screenshots, caller numbers, URLs, and payment UTR/reference
                  numbers ready for bank disputes and official cybercrime portals.
                </p>
              </div>
            </div>
          </div>
        ) : (
          (() => {
            const sevUI = getSeverityPresentation(plan.severity);
            const SevIcon = sevUI.icon;
            return (
              <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 overflow-hidden">
                {/* Severity Header */}
                <div className={`p-6 border-b ${sevUI.surfaceClass}`}>
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5">
                      <SevIcon className={`w-5 h-5 shrink-0 ${sevUI.textClass}`} />
                      <span
                        className={`font-display text-xl font-extrabold tracking-tight ${sevUI.textClass}`}
                      >
                        {plan.severity} Incident
                      </span>
                    </div>
                    <span
                      className={`font-mono text-[11px] uppercase px-2.5 py-1 rounded border ${sevUI.badgeClass}`}
                    >
                      {completedCount} / {plan.recoveryChecklist.length} Steps Done
                    </span>
                  </div>

                  <p className="mt-3 text-sm text-[#f8f9fa]/90 leading-relaxed">
                    {plan.summary}
                  </p>
                  <p className="mt-2 text-xs text-[#f8f9fa]/70 leading-relaxed">
                    <strong className="text-[#f8f9fa]">Why this severity:</strong>{" "}
                    {plan.severityReason}
                  </p>
                  <p className="mt-2 text-xs text-emerald-300/90 leading-relaxed">
                    {plan.reassuranceNote}
                  </p>
                  <p className="mt-2 font-mono text-[11px] text-[#f8f9fa]/55">
                    {plan.disclaimer}
                  </p>
                </div>

                <div className="divide-y divide-white/10">
                  {/* Clarifying Questions */}
                  {plan.followUpQuestions.length > 0 && (
                    <div className="p-6">
                      <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa] mb-2.5">
                        Helpful Questions to Clarify Risk
                      </h3>
                      <ul className="space-y-2">
                        {plan.followUpQuestions.map((q, idx) => (
                          <li
                            key={idx}
                            className="flex items-start gap-2 text-sm text-[#f8f9fa]/80"
                          >
                            <HelpCircle className="w-4 h-4 text-[#3b82f6] shrink-0 mt-0.5" />
                            <span>{q}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Interactive Recovery Checklist */}
                  <div className="p-6">
                    <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa] mb-1">
                      Prioritized Recovery Checklist
                    </h3>
                    <p className="text-xs text-[#f8f9fa]/55 mb-4">
                      Follow these actions from top to bottom and check each one off as
                      you complete it.
                    </p>

                    <div className="space-y-3">
                      {plan.recoveryChecklist.map((step) => {
                        const isDone = Boolean(completedSteps[step.id]);
                        return (
                          <label
                            key={step.id}
                            className={`flex items-start gap-3 p-3.5 rounded-[4px] border cursor-pointer transition-colors ${
                              isDone
                                ? "bg-white/[0.02] border-white/10 opacity-60"
                                : "bg-white/[0.03] border-white/10 hover:border-white/25"
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={isDone}
                              onChange={() =>
                                setCompletedSteps((prev) => ({
                                  ...prev,
                                  [step.id]: !prev[step.id],
                                }))
                              }
                              className="mt-0.5 h-4 w-4 rounded border-white/25 bg-[#0f1012] text-[#3b82f6] focus:ring-[#3b82f6] cursor-pointer"
                            />
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-baseline justify-between gap-2">
                                <span
                                  className={`text-sm font-medium ${
                                    isDone
                                      ? "line-through text-[#f8f9fa]/50"
                                      : "text-[#f8f9fa]"
                                  }`}
                                >
                                  {step.task}
                                </span>
                                <span
                                  className={`font-mono text-[11px] uppercase ${
                                    step.priority === "Immediate"
                                      ? "text-red-400 font-bold"
                                      : step.priority === "Urgent"
                                        ? "text-amber-400 font-bold"
                                        : step.priority === "Recommended"
                                          ? "text-[#3b82f6]"
                                          : "text-[#f8f9fa]/60"
                                  }`}
                                >
                                  {step.priority}
                                </span>
                              </div>
                              <p className="mt-1 text-xs text-[#f8f9fa]/65 leading-relaxed">
                                {step.reason}
                              </p>
                            </div>
                          </label>
                        );
                      })}
                    </div>
                  </div>

                  {/* Verified Reporting Resources */}
                  <div className="p-6">
                    <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa] mb-3">
                      Official Reporting &amp; Emergency Contacts
                    </h3>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {plan.reportingResources.map((res, idx) => (
                        <div
                          key={idx}
                          className="p-3.5 rounded-[4px] bg-white/[0.03] border border-white/10 space-y-1.5"
                        >
                          <div className="text-sm font-semibold text-[#f8f9fa]">
                            {res.label}
                          </div>
                          {res.url && res.url.startsWith("https://") ? (
                            <a
                              href={res.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1.5 font-mono text-xs text-[#3b82f6] hover:text-blue-400 underline break-all"
                            >
                              <span>{res.contact}</span>
                              <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                            </a>
                          ) : (
                            <div className="inline-flex items-center gap-1.5 font-mono text-xs text-amber-300">
                              <PhoneCall className="w-3.5 h-3.5 shrink-0" />
                              <span>{res.contact}</span>
                            </div>
                          )}
                          <p className="text-xs text-[#f8f9fa]/65 leading-relaxed">
                            {res.detail}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Evidence & Secret-Free Incident Report */}
                  <div className="p-6 space-y-4">
                    <div>
                      <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa] mb-2">
                        Evidence to Preserve
                      </h3>
                      <ul className="space-y-1.5 text-xs text-[#f8f9fa]/75">
                        {plan.evidenceToPreserve.map((item, idx) => (
                          <li key={idx}>• {item}</li>
                        ))}
                      </ul>
                    </div>

                    <div className="pt-4 border-t border-white/10">
                      <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
                        <div className="flex items-center gap-2">
                          <FileText className="w-4 h-4 text-[#3b82f6]" />
                          <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                            Secret-Free Incident Summary Report
                          </h3>
                        </div>
                        <button
                          type="button"
                          onClick={handleCopyIncidentReport}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 font-mono text-xs uppercase text-[#f8f9fa]/85 bg-white/[0.06] border border-white/15 hover:bg-white/10 rounded-[4px] cursor-pointer"
                        >
                          {copiedReport ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                              <span>Copied Report</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5" />
                              <span>Copy Incident Report</span>
                            </>
                          )}
                        </button>
                      </div>
                      <pre className="p-3.5 rounded-[4px] bg-[#0f1012] border border-white/10 font-mono text-[11px] text-[#f8f9fa]/75 whitespace-pre-wrap break-words leading-relaxed max-h-64 overflow-y-auto">
                        {incidentReportText}
                      </pre>
                    </div>
                  </div>
                </div>
              </div>
            );
          })()
        )}
      </section>
    </div>
  );
};
