import React from "react";
import {
  Globe,
  ShieldAlert,
  AlertTriangle,
  ShieldCheck,
  Shield,
  ArrowRight,
  Lock,
  Unlock,
  ServerCrash,
  Radio,
} from "lucide-react";
import type {
  RiskVerdict,
  ThreatProviderStatus,
  UrlInspection,
} from "../types";

interface WebsiteIntelligencePanelProps {
  urlInspections: UrlInspection[];
}

function getRiskBadgeClass(verdict?: RiskVerdict): string {
  switch (verdict) {
    case "High Risk":
      return "bg-red-500/10 border-red-500/30 text-red-400";
    case "Suspicious":
      return "bg-amber-500/10 border-amber-500/30 text-amber-400";
    case "Low Risk":
      return "bg-blue-500/10 border-blue-500/30 text-blue-400";
    case "Safe":
      return "bg-emerald-500/10 border-emerald-500/30 text-emerald-400";
    default:
      return "bg-white/5 border-white/15 text-[#f8f9fa]/75";
  }
}

function getVerdictIcon(verdict?: RiskVerdict) {
  switch (verdict) {
    case "High Risk":
      return ShieldAlert;
    case "Suspicious":
      return AlertTriangle;
    case "Safe":
      return ShieldCheck;
    case "Low Risk":
    default:
      return Shield;
  }
}

function getThreatStatusClass(status: ThreatProviderStatus): string {
  switch (status) {
    case "Match Found":
    case "Blocked (Unsafe Destination)":
      return "text-red-400";
    case "No Match Found":
      return "text-[#f8f9fa]/85";
    case "Not Verified":
    case "Unknown":
    case "Unavailable":
    default:
      return "text-amber-300/90";
  }
}

/**
 * Dedicated Website Intelligence & URL Forensics UI section.
 * Displays a visual PSL domain structure diagram, brand impersonation warnings,
 * SSRF blocks, threat intelligence provider statuses (never claiming "Safe" on
 * unverified domains), redirect chain hops, and actionable URL indicators.
 */
export const WebsiteIntelligencePanel: React.FC<
  WebsiteIntelligencePanelProps
> = ({ urlInspections }) => {
  if (urlInspections.length === 0) {
    return null;
  }

  return (
    <div className="p-6">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-[#3b82f6]" />
          <h2 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
            Website Intelligence &amp; URL Forensics ({urlInspections.length})
          </h2>
        </div>
        <span className="font-mono text-[11px] text-[#f8f9fa]/55">
          Analyzed safely without opening links in your browser
        </span>
      </div>

      <div className="space-y-5">
        {urlInspections.map((urlItem, idx) => {
          const structure = urlItem.domainStructure;
          const indicators = urlItem.indicators ?? [];
          const brandImp = urlItem.brandImpersonation;
          const threatIntel = urlItem.threatIntelligence;
          const redirect = urlItem.redirectAnalysis;
          const VerdictIcon = getVerdictIcon(urlItem.verdict);

          return (
            <div
              key={idx}
              className="bg-white/[0.03] border border-white/10 rounded-[6px] p-4 sm:p-5 space-y-4"
            >
              {/* Header: Submitted URL + Overall Risk Assessment */}
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 pb-3 border-b border-white/10">
                <div className="min-w-0 space-y-1">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/50">
                    Submitted URL
                  </div>
                  <div className="font-mono text-xs text-[#f8f9fa] break-all">
                    {urlItem.normalizedUrl}
                  </div>
                </div>

                {urlItem.verdict !== undefined && urlItem.riskScore !== undefined && (
                  <div
                    className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-[4px] border font-mono text-xs uppercase shrink-0 ${getRiskBadgeClass(urlItem.verdict)}`}
                  >
                    <VerdictIcon className="w-3.5 h-3.5 shrink-0" />
                    <span className="font-bold">{urlItem.verdict}</span>
                    <span className="opacity-60">·</span>
                    <span className="tabular-nums font-bold">
                      {urlItem.riskScore}/100
                    </span>
                  </div>
                )}
              </div>

              {/* SSRF / Unsafe Destination Alert */}
              {urlItem.ssrfBlocked && (
                <div className="p-3 rounded-[4px] bg-red-500/10 border border-red-500/30 flex items-start gap-2.5 text-xs text-red-300">
                  <ServerCrash className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-mono uppercase text-[10px] font-bold text-red-400">
                      Blocked Destination (SSRF Protection)
                    </div>
                    <p className="mt-0.5 leading-relaxed">
                      {urlItem.ssrfReason ??
                        "Destination targets a localhost, private IP, or non-HTTP(S) scheme and was never contacted."}
                    </p>
                  </div>
                </div>
              )}

              {/* Brand Impersonation Banner */}
              {brandImp?.detected && (
                <div className="p-3 rounded-[4px] bg-amber-500/10 border border-amber-500/30 flex items-start gap-2.5 text-xs text-amber-200">
                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-mono uppercase text-[10px] font-bold text-amber-400">
                      Brand Impersonation Detected:{" "}
                      {brandImp.suspectedBrands.join(", ")}
                    </div>
                    <p className="mt-0.5 leading-relaxed">{brandImp.reason}</p>
                  </div>
                </div>
              )}

              {/* Visual Domain Structure Diagram */}
              <div className="bg-[#0f1012] border border-white/10 rounded-[4px] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold">
                    Visual Domain Structure Diagram
                  </span>
                  <span className="inline-flex items-center gap-1 font-mono text-[10px] uppercase text-[#f8f9fa]/55">
                    {urlItem.protocol === "https" ? (
                      <>
                        <Lock className="w-3 h-3 text-emerald-400" />
                        <span>Encrypted HTTPS</span>
                      </>
                    ) : (
                      <>
                        <Unlock className="w-3 h-3 text-amber-400" />
                        <span>{urlItem.protocol.toUpperCase()}</span>
                      </>
                    )}
                  </span>
                </div>

                {/* Segmented URL Anatomy */}
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
                  <span className="px-2 py-1 rounded bg-white/[0.04] border border-white/10 text-[#f8f9fa]/70">
                    {urlItem.protocol}://
                  </span>

                  {urlItem.subdomain && (
                    <>
                      <span
                        className={`px-2 py-1 rounded border break-all ${
                          brandImp?.detected || (structure?.subdomainDepth ?? 0) >= 2
                            ? "bg-amber-500/15 border-amber-500/30 text-amber-300"
                            : "bg-white/[0.05] border-white/15 text-[#f8f9fa]/80"
                        }`}
                        title="Subdomain prefix (controlled by the registered owner below)"
                      >
                        {urlItem.subdomain}
                      </span>
                      <span className="text-[#f8f9fa]/40">.</span>
                    </>
                  )}

                  <span
                    className="px-2.5 py-1 rounded bg-[#3b82f6]/15 border border-[#3b82f6]/40 text-blue-300 font-bold break-all"
                    title="True registered owner (Public Suffix List)"
                  >
                    {urlItem.registeredDomain}
                  </span>

                  {structure?.port && (
                    <span className="px-2 py-1 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300">
                      :{structure.port}
                    </span>
                  )}

                  <span className="px-2 py-1 rounded bg-white/[0.03] border border-white/10 text-[#f8f9fa]/60 break-all">
                    {urlItem.pathAndQuery}
                  </span>
                </div>

                {/* Legend / Callouts */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-2 border-t border-white/10 text-xs">
                  <div>
                    <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                      Registered Domain
                    </div>
                    <div className="font-mono font-bold text-blue-300 mt-0.5 break-all">
                      {urlItem.registeredDomain}
                    </div>
                  </div>
                  <div>
                    <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                      Parsed Hostname
                    </div>
                    <div className="font-mono text-[#f8f9fa]/85 mt-0.5 break-all">
                      {urlItem.hostname}
                    </div>
                  </div>
                  <div>
                    <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                      Subdomain Prefix
                    </div>
                    <div className="font-mono text-[#f8f9fa]/80 mt-0.5 break-all">
                      {urlItem.subdomain || "(none)"}
                    </div>
                  </div>
                  <div>
                    <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                      Public Suffix / TLD
                    </div>
                    <div className="font-mono text-[#f8f9fa]/80 mt-0.5">
                      {structure?.publicSuffix
                        ? `.${structure.publicSuffix}`
                        : urlItem.tld
                          ? `.${urlItem.tld}`
                          : "(IP / none)"}
                    </div>
                  </div>
                </div>

                {structure?.isPunycode && structure.unicodeHostname && (
                  <p className="text-[11px] font-mono text-amber-300">
                    Decoded Internationalized Domain: {structure.unicodeHostname}
                  </p>
                )}
              </div>

              {/* Threat Intelligence Status Grid */}
              {threatIntel && (
                <div className="bg-[#0f1012]/70 border border-white/10 rounded-[4px] p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold">
                      Threat Intelligence Status
                    </span>
                    <span className="font-mono text-[11px] uppercase px-2 py-0.5 rounded bg-white/5 border border-white/15 text-[#f8f9fa]/85">
                      Overall: {threatIntel.overallStatus}
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                    <div className="p-2.5 rounded bg-white/[0.02] border border-white/10">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">
                          {threatIntel.safeBrowsing.provider}
                        </span>
                        <span
                          className={`font-mono text-[10px] uppercase font-bold ${getThreatStatusClass(threatIntel.safeBrowsing.status)}`}
                        >
                          {threatIntel.safeBrowsing.status}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-[#f8f9fa]/65">
                        {threatIntel.safeBrowsing.summary}
                      </p>
                    </div>

                    <div className="p-2.5 rounded bg-white/[0.02] border border-white/10">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">
                          DNS Records
                        </span>
                        <span
                          className={`font-mono text-[10px] uppercase font-bold ${getThreatStatusClass(threatIntel.dns.status)}`}
                        >
                          {threatIntel.dns.status}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-[#f8f9fa]/65">
                        {threatIntel.dns.summary}
                      </p>
                    </div>

                    <div className="p-2.5 rounded bg-white/[0.02] border border-white/10">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">
                          Domain Registration (RDAP)
                        </span>
                        <span
                          className={`font-mono text-[10px] uppercase font-bold ${getThreatStatusClass(threatIntel.registration.status)}`}
                        >
                          {threatIntel.registration.status}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-[#f8f9fa]/65">
                        {threatIntel.registration.summary}
                      </p>
                    </div>

                    <div className="p-2.5 rounded bg-white/[0.02] border border-white/10">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[10px] uppercase text-[#f8f9fa]/55">
                          TLS Certificate
                        </span>
                        <span
                          className={`font-mono text-[10px] uppercase font-bold ${getThreatStatusClass(threatIntel.certificate.status)}`}
                        >
                          {threatIntel.certificate.status}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-[#f8f9fa]/65">
                        {threatIntel.certificate.summary}
                      </p>
                    </div>
                  </div>
                </div>
              )}

              {/* Redirect Chain Analysis */}
              {redirect && redirect.status !== "Not Checked" && (
                <div className="bg-[#0f1012]/70 border border-white/10 rounded-[4px] p-4 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold">
                      <Radio className="w-3.5 h-3.5 text-[#3b82f6]" />
                      <span>Redirect Chain Analysis</span>
                    </span>
                    <span
                      className={`font-mono text-[10px] uppercase font-bold ${
                        redirect.status === "Blocked (SSRF Protection)"
                          ? "text-red-400"
                          : redirect.crossDomainRedirect
                            ? "text-amber-400"
                            : "text-[#f8f9fa]/75"
                      }`}
                    >
                      {redirect.status}
                    </span>
                  </div>
                  <p className="text-xs text-[#f8f9fa]/70">{redirect.summary}</p>
                  {redirect.hops.length > 0 && (
                    <div className="space-y-1.5 pt-1">
                      {redirect.hops.map((hop) => (
                        <div
                          key={hop.hop}
                          className="flex flex-wrap items-center gap-2 text-[11px] font-mono bg-white/[0.02] border border-white/10 rounded px-2.5 py-1.5"
                        >
                          <span className="text-[#3b82f6] font-bold">
                            #{hop.hop}
                          </span>
                          {hop.statusCode !== undefined && (
                            <span className="text-[#f8f9fa]/60">
                              [{hop.statusCode}]
                            </span>
                          )}
                          <span className="text-[#f8f9fa]/85 break-all flex-1">
                            {hop.url}
                          </span>
                          <ArrowRight className="w-3 h-3 text-[#f8f9fa]/35 shrink-0" />
                          <span className="text-blue-300">
                            {hop.registeredDomain}
                          </span>
                          {hop.blockedReason && (
                            <span className="w-full text-red-400">
                              Blocked: {hop.blockedReason}
                            </span>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Suspicious Indicators & Recommendations */}
              {indicators.length > 0 ? (
                <div className="pt-2 border-t border-white/10 space-y-2">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold">
                    Suspicious Indicators ({indicators.length})
                  </div>
                  <ul className="space-y-1.5">
                    {indicators.map((ind, iIdx) => (
                      <li
                        key={iIdx}
                        className="text-xs flex items-start gap-2 text-[#f8f9fa]/80"
                      >
                        <span
                          className={`font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border shrink-0 mt-0.5 ${
                            ind.severity === "High"
                              ? "bg-red-500/10 border-red-500/30 text-red-400"
                              : ind.severity === "Medium"
                                ? "bg-amber-500/10 border-amber-500/30 text-amber-400"
                                : "bg-white/5 border-white/15 text-[#f8f9fa]/60"
                          }`}
                        >
                          {ind.severity}
                        </span>
                        <span className="leading-relaxed">
                          <strong className="text-[#f8f9fa]">{ind.label}:</strong>{" "}
                          {ind.detail}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : urlItem.flags.length > 0 ? (
                <ul className="pt-2.5 border-t border-white/10 space-y-1 text-xs text-red-300">
                  {urlItem.flags.map((flagText, fIdx) => (
                    <li key={fIdx}>• {flagText}</li>
                  ))}
                </ul>
              ) : (
                <p className="pt-2.5 border-t border-white/10 text-xs text-[#f8f9fa]/70">
                  • No structural spoofing flags were observed in the URL syntax, though
                  unverified sites should still be confirmed independently.
                </p>
              )}

              {urlItem.recommendations && urlItem.recommendations.length > 0 && (
                <div className="pt-2 border-t border-white/10 space-y-1">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/55 font-bold">
                    URL Guidance
                  </div>
                  {urlItem.recommendations.map((rec, rIdx) => (
                    <p key={rIdx} className="text-xs text-[#f8f9fa]/70 leading-relaxed">
                      • {rec}
                    </p>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
