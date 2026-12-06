import React from "react";
import {
  MailCheck,
  MailWarning,
  ShieldCheck,
  ShieldAlert,
  HelpCircle,
  Paperclip,
  FileWarning,
  Server,
} from "lucide-react";
import type { EmailAuthStatus, EmailForensicReport } from "../types";

interface EmailForensicsPanelProps {
  forensics: EmailForensicReport;
}

function getAuthBadgeStyle(status: EmailAuthStatus): {
  cardClass: string;
  textClass: string;
  icon: React.ComponentType<{ className?: string }>;
} {
  switch (status) {
    case "Pass":
      return {
        cardClass: "bg-emerald-500/10 border-emerald-500/30",
        textClass: "text-emerald-400",
        icon: ShieldCheck,
      };
    case "Fail":
      return {
        cardClass: "bg-red-500/10 border-red-500/30",
        textClass: "text-red-400",
        icon: ShieldAlert,
      };
    case "Neutral":
    case "None":
      return {
        cardClass: "bg-amber-500/10 border-amber-500/30",
        textClass: "text-amber-300",
        icon: MailWarning,
      };
    case "Unknown":
    case "Not Provided":
    default:
      return {
        cardClass: "bg-white/[0.03] border-white/15",
        textClass: "text-[#f8f9fa]/70",
        icon: HelpCircle,
      };
  }
}

function formatBytes(bytes?: number): string {
  if (bytes === undefined || !Number.isFinite(bytes)) return "Unknown size";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Displays the Email Forensics & Header Analysis report inside AssessmentReport:
 * Sender Identity Card, Reply-To comparison, SPF/DKIM/DMARC authentication cards,
 * Raw Header inspection panel, and metadata-only Attachment Warning panel.
 */
export const EmailForensicsPanel: React.FC<EmailForensicsPanelProps> = ({
  forensics,
}) => {
  const { senderIdentity, authentication, attachments, headerFlags } = forensics;

  return (
    <div className="p-6 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <MailCheck className="w-4 h-4 text-[#3b82f6]" />
          <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
            Email Forensics &amp; Header Analysis
          </h2>
        </div>
        <span className="font-mono text-[11px] text-[#f8f9fa]/55">
          {forensics.parsedFromRawSource
            ? "Parsed from pasted email source"
            : "Passive metadata & header check"}
        </span>
      </div>

      {/* 1. Sender Identity Card & Reply-To Comparison */}
      <div className="bg-white/[0.03] border border-white/10 rounded-[6px] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold">
            Sender Identity &amp; Reply-To Comparison
          </span>
          {senderIdentity.replyToMismatch ? (
            <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 font-bold">
              Reply-To Mismatch
            </span>
          ) : (
            <span className="font-mono text-[10px] uppercase px-2 py-0.5 rounded bg-white/5 border border-white/15 text-[#f8f9fa]/70">
              {senderIdentity.replyToAddress !== "(not provided)"
                ? "Reply-To Domain Matches"
                : "No Separate Reply-To"}
            </span>
          )}
        </div>

        <p className="text-xs text-[#f8f9fa]/80 leading-relaxed">
          {senderIdentity.summary}
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-2 border-t border-white/10 text-xs">
          <div>
            <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
              Display Name
            </div>
            <div className="text-[#f8f9fa] font-medium mt-0.5 break-words">
              {senderIdentity.displayName}
            </div>
          </div>
          <div>
            <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
              From Address
            </div>
            <div className="font-mono text-[#f8f9fa]/90 mt-0.5 break-all">
              {senderIdentity.senderAddress}
            </div>
          </div>
          <div>
            <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
              Registered Domain
            </div>
            <div className="font-mono font-bold text-blue-300 mt-0.5 break-all">
              {senderIdentity.senderDomain}
            </div>
          </div>
          <div>
            <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
              Reply-To Address
            </div>
            <div className="font-mono text-[#f8f9fa]/85 mt-0.5 break-all">
              {senderIdentity.replyToAddress}
            </div>
          </div>
        </div>

        {senderIdentity.domainIssues.length > 0 && (
          <ul className="pt-2 border-t border-white/10 space-y-1 text-xs text-red-300">
            {senderIdentity.domainIssues.map((issue, idx) => (
              <li key={idx}>• {issue}</li>
            ))}
          </ul>
        )}
      </div>

      {/* 2. Authentication Status Cards (SPF / DKIM / DMARC) */}
      <div className="space-y-2.5">
        <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold">
          Email Authentication Results
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {authentication.results.map((auth) => {
            const ui = getAuthBadgeStyle(auth.status);
            const AuthIcon = ui.icon;
            return (
              <div
                key={auth.mechanism}
                className={`rounded-[4px] border p-3.5 space-y-1.5 ${ui.cardClass}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-[#f8f9fa]">
                    {auth.mechanism}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 font-mono text-[11px] uppercase font-bold ${ui.textClass}`}
                  >
                    <AuthIcon className="w-3.5 h-3.5 shrink-0" />
                    <span>{auth.status}</span>
                  </span>
                </div>
                <p className="text-[11px] text-[#f8f9fa]/70 leading-relaxed">
                  {auth.evidence}
                </p>
              </div>
            );
          })}
        </div>

        <p className="text-[11px] text-[#f8f9fa]/55 leading-relaxed">
          {authentication.caveatNote}
        </p>
      </div>

      {/* 3. Header Inspection Panel */}
      {(authentication.rawAuthenticationResults ||
        authentication.returnPath ||
        authentication.messageId ||
        authentication.receivedHopCount > 0 ||
        headerFlags.length > 0) && (
        <div className="bg-[#0f1012]/80 border border-white/10 rounded-[4px] p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/65 font-bold">
              <Server className="w-3.5 h-3.5 text-[#3b82f6]" />
              <span>Header Inspection Panel</span>
            </span>
            <span className="font-mono text-[10px] text-[#f8f9fa]/55">
              Received Hops: {authentication.receivedHopCount}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            {authentication.returnPath && (
              <div>
                <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                  Return-Path
                </div>
                <div className="font-mono text-[#f8f9fa]/85 mt-0.5 break-all">
                  {authentication.returnPath}
                </div>
              </div>
            )}
            {authentication.messageId && (
              <div>
                <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                  Message-ID
                </div>
                <div className="font-mono text-[#f8f9fa]/85 mt-0.5 break-all">
                  {authentication.messageId}
                </div>
              </div>
            )}
          </div>

          {authentication.rawAuthenticationResults && (
            <div>
              <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                Authentication-Results Header
              </div>
              <div className="mt-1 font-mono text-[11px] text-[#f8f9fa]/75 bg-white/[0.02] border border-white/10 rounded p-2.5 break-all">
                {authentication.rawAuthenticationResults}
              </div>
            </div>
          )}

          {headerFlags.length > 0 && (
            <ul className="pt-2 border-t border-white/10 space-y-1 text-xs text-amber-300">
              {headerFlags.map((flag, idx) => (
                <li key={idx}>• {flag}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* 4. Attachment Warning Panel (Metadata Only) */}
      {attachments.length > 0 && (
        <div className="bg-white/[0.03] border border-white/10 rounded-[4px] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/65 font-bold">
              <Paperclip className="w-3.5 h-3.5 text-[#3b82f6]" />
              <span>Attachment Metadata Inspection ({attachments.length})</span>
            </span>
            <span className="font-mono text-[10px] text-[#f8f9fa]/50">
              Metadata check only · Files are never opened or executed
            </span>
          </div>

          <div className="space-y-2.5">
            {attachments.map((att, idx) => (
              <div
                key={idx}
                className="p-3 rounded bg-[#0f1012] border border-white/10 space-y-1.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="inline-flex items-center gap-2 min-w-0">
                    <FileWarning
                      className={`w-4 h-4 shrink-0 ${
                        att.riskLevel === "High"
                          ? "text-red-400"
                          : att.riskLevel === "Medium"
                            ? "text-amber-400"
                            : "text-[#f8f9fa]/60"
                      }`}
                    />
                    <span className="font-mono text-xs text-[#f8f9fa] font-semibold break-all">
                      {att.filename}
                    </span>
                  </div>
                  <span
                    className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded border ${
                      att.riskLevel === "High"
                        ? "bg-red-500/10 border-red-500/30 text-red-400"
                        : att.riskLevel === "Medium"
                          ? "bg-amber-500/10 border-amber-500/30 text-amber-300"
                          : "bg-white/5 border-white/15 text-[#f8f9fa]/70"
                    }`}
                  >
                    {att.riskLevel} Format Risk
                  </span>
                </div>
                <div className="font-mono text-[11px] text-[#f8f9fa]/55">
                  Ext: {att.extension} · MIME: {att.mimeType || "not specified"} · Size:{" "}
                  {formatBytes(att.sizeBytes)}
                </div>
                <ul className="space-y-1 text-xs text-[#f8f9fa]/75 pt-1">
                  {att.warnings.map((w, wIdx) => (
                    <li key={wIdx}>• {w}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
