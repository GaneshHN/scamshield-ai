import React, { useRef, useState } from "react";
import {
  QrCode,
  Upload,
  X,
  Copy,
  Check,
  ShieldAlert,
  AlertTriangle,
  Shield,
  ShieldCheck,
  CreditCard,
  Info,
  SearchCheck,
} from "lucide-react";
import type {
  QrDestinationType,
  QrScanResult,
  RiskVerdict,
} from "../types";
import { WebsiteIntelligencePanel } from "./WebsiteIntelligencePanel";
import { parseApiJson } from "../utils/api";

interface UploadedQrImage {
  mimeType: string;
  data: string;
  previewUrl: string;
  name: string;
  width: number;
  height: number;
  sizeBytes: number;
}

const DESTINATION_LABELS: Record<QrDestinationType, string> = {
  url: "Website URL",
  payment_uri: "Payment URI (UPI / Crypto)",
  contact: "Contact Card",
  wifi: "Wi-Fi Network",
  plain_text: "Plain Text",
  other: "Action URI Scheme",
};

function getVerdictUI(verdict: RiskVerdict) {
  switch (verdict) {
    case "High Risk":
      return {
        icon: ShieldAlert,
        badgeClass: "bg-red-500/10 border-red-500/30 text-red-400",
        surfaceClass: "bg-red-500/10 border-red-500/30",
        textClass: "text-red-400",
      };
    case "Suspicious":
      return {
        icon: AlertTriangle,
        badgeClass: "bg-amber-500/10 border-amber-500/30 text-amber-400",
        surfaceClass: "bg-amber-500/10 border-amber-500/30",
        textClass: "text-amber-400",
      };
    case "Low Risk":
      return {
        icon: Shield,
        badgeClass: "bg-blue-500/10 border-blue-500/30 text-blue-400",
        surfaceClass: "bg-blue-500/10 border-blue-500/30",
        textClass: "text-blue-400",
      };
    case "Safe":
    default:
      return {
        icon: ShieldCheck,
        badgeClass: "bg-emerald-500/10 border-emerald-500/30 text-emerald-400",
        surfaceClass: "bg-emerald-500/10 border-emerald-500/30",
        textClass: "text-emerald-400",
      };
  }
}

interface QrScannerViewProps {
  initialQrImage?: UploadedQrImage | null;
  initialScanResult?: QrScanResult | null;
}

/**
 * QR Code Scam & Phishing Detection workspace.
 * Validates PNG/JPEG/WebP QR images client-side, uploads safely to POST /api/scan-qr,
 * and displays extracted payloads, payment URI details, URL forensics, warnings,
 * and a copy-extracted-text control.
 */
export const QrScannerView: React.FC<QrScannerViewProps> = ({
  initialQrImage = null,
  initialScanResult = null,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [qrImage, setQrImage] = useState<UploadedQrImage | null>(initialQrImage);
  const [isDragging, setIsDragging] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<QrScanResult | null>(
    initialScanResult
  );
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);

  const handleFile = (file: File) => {
    setUploadError(null);
    setScanError(null);
    const allowed = ["image/png", "image/jpeg", "image/webp"];
    if (!allowed.includes(file.type)) {
      setUploadError("Please upload a PNG, JPEG, or WebP QR code image.");
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setUploadError("QR image must be 5 MB or smaller.");
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      const commaIndex = result.indexOf(",");
      if (commaIndex === -1) {
        setUploadError("Unable to read QR image file.");
        return;
      }

      // Inspect pixel dimensions safely in browser memory before allowing scan
      const probe = new Image();
      probe.onload = () => {
        if (probe.naturalWidth < 16 || probe.naturalHeight < 16) {
          setUploadError("Image dimensions are too small (minimum 16x16 px).");
          return;
        }
        if (probe.naturalWidth > 8000 || probe.naturalHeight > 8000) {
          setUploadError("Image dimensions exceed 8000x8000 px limit.");
          return;
        }
        setQrImage({
          mimeType: file.type,
          data: result.slice(commaIndex + 1),
          previewUrl: result,
          name: file.name,
          width: probe.naturalWidth,
          height: probe.naturalHeight,
          sizeBytes: file.size,
        });
        setScanResult(null);
      };
      probe.onerror = () => {
        setUploadError("Unable to decode image dimensions. Please choose a valid image.");
      };
      probe.src = result;
    };
    reader.readAsDataURL(file);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      handleFile(file);
    }
  };

  const handleScanQr = async () => {
    if (!qrImage || isScanning) return;
    setIsScanning(true);
    setScanError(null);

    try {
      const resp = await fetch("/api/scan-qr", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          image: {
            mimeType: qrImage.mimeType,
            data: qrImage.data,
          },
        }),
      });
      const data = await parseApiJson<QrScanResult>(
        resp,
        "Unable to scan QR code image."
      );
      setScanResult(data);
    } catch (err) {
      setScanError(
        err instanceof Error ? err.message : "Failed to inspect QR code."
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleCopyPayload = async (text: string, idx: number) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedIndex(idx);
      setTimeout(() => setCopiedIndex(null), 2000);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[440px_1fr] gap-8 items-start">
      {/* Left Upload & Preview Panel */}
      <section
        aria-label="Upload QR code image"
        className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 p-6 space-y-5"
      >
        <div>
          <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-2">
            Offline-First QR Decoding
          </span>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold leading-[1.02] tracking-[-0.04em] text-[#f8f9fa]">
            QR Code Security Scanner
          </h1>
          <p className="mt-2.5 text-sm text-[#f8f9fa]/65 leading-relaxed">
            Upload a QR code image to inspect hidden URLs, UPI payment links, or text
            payloads safely before opening or paying.
          </p>
        </div>

        <input
          ref={fileInputRef}
          type="file"
          accept="image/png,image/jpeg,image/webp"
          className="sr-only"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) handleFile(file);
            e.target.value = "";
          }}
        />

        {qrImage ? (
          <div className="border border-white/15 rounded-[6px] p-4 bg-white/[0.03] space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] text-[#f8f9fa]/80 truncate">
                {qrImage.name}
              </span>
              <button
                type="button"
                onClick={() => {
                  setQrImage(null);
                  setScanResult(null);
                  setScanError(null);
                }}
                className="font-mono text-[11px] uppercase text-[#f8f9fa]/60 hover:text-red-400 inline-flex items-center gap-1 cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
                Remove
              </button>
            </div>
            <div className="bg-white rounded-[4px] p-3 flex items-center justify-center max-h-64 overflow-hidden">
              <img
                src={qrImage.previewUrl}
                alt="Uploaded QR code preview"
                className="max-h-56 w-auto object-contain"
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-[#f8f9fa]/55">
              <span>
                {qrImage.width} × {qrImage.height} px
              </span>
              <span>{(qrImage.sizeBytes / 1024).toFixed(1)} KB</span>
            </div>
          </div>
        ) : (
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                fileInputRef.current?.click();
              }
            }}
            className={`border border-dashed rounded-[6px] px-5 py-10 text-center cursor-pointer transition-colors ${
              isDragging
                ? "border-[#3b82f6] bg-[#3b82f6]/10"
                : "border-white/15 bg-white/[0.02] hover:bg-white/[0.04] hover:border-white/25"
            }`}
          >
            <Upload className="w-6 h-6 text-[#3b82f6] mx-auto mb-2.5" />
            <p className="text-sm font-medium text-[#f8f9fa]/85">
              Click to select or drag a QR code image here
            </p>
            <p className="font-mono text-[11px] text-[#f8f9fa]/50 mt-1.5">
              Supports PNG, JPEG, or WebP up to 5 MB
            </p>
          </div>
        )}

        {uploadError && (
          <div
            role="alert"
            className="px-3.5 py-2.5 rounded-[4px] border border-red-500/30 bg-red-500/10 text-xs text-red-300"
          >
            {uploadError}
          </div>
        )}

        {scanError && (
          <div
            role="alert"
            className="px-3.5 py-2.5 rounded-[4px] border border-red-500/30 bg-red-500/10 text-xs text-red-300"
          >
            {scanError}
          </div>
        )}

        <button
          type="button"
          disabled={!qrImage || isScanning}
          onClick={handleScanQr}
          className="w-full inline-flex items-center justify-center gap-2 px-4 py-3.5 text-xs font-mono font-bold uppercase tracking-wider text-white bg-[#3b82f6] hover:bg-[#2563eb] disabled:bg-white/10 disabled:text-[#f8f9fa]/40 rounded-[4px] transition-colors cursor-pointer disabled:cursor-not-allowed"
        >
          <SearchCheck className="w-4 h-4 shrink-0" />
          <span>{isScanning ? "Decoding & Inspecting..." : "Scan QR Code"}</span>
        </button>

        <div className="p-3 rounded-[4px] bg-amber-500/10 border border-amber-500/25 flex items-start gap-2 text-xs text-amber-200/90 leading-relaxed">
          <Info className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <span>
            QR code scanning inspects encoded text only—it never verifies whether a
            merchant or payment recipient is genuine, and never initiates a payment.
          </span>
        </div>
      </section>

      {/* Right QR Analysis Report Panel */}
      <section aria-label="QR code security assessment">
        {isScanning ? (
          <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 p-8 space-y-4 animate-pulse">
            <div className="h-5 w-44 bg-white/10 rounded" />
            <div className="h-8 w-72 bg-white/10 rounded" />
            <div className="h-24 w-full bg-white/5 rounded" />
          </div>
        ) : !scanResult ? (
          <div className="border border-white/10 rounded-[6px] bg-[#0f1012]/80 p-8 space-y-5">
            <div className="flex items-center gap-2.5">
              <QrCode className="w-5 h-5 text-[#3b82f6]" />
              <h2 className="font-display text-2xl font-extrabold tracking-tight text-[#f8f9fa]">
                Inspect what is inside before you scan with your phone
              </h2>
            </div>
            <p className="text-sm text-[#f8f9fa]/70 leading-relaxed max-w-2xl">
              Quishing (QR phishing) and fraudulent payment QR stickers hide shortened
              links, lookalike login domains, or outgoing UPI payment requests inside
              an image. Upload any screenshot or photo to decode and inspect its payload
              safely.
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2 text-xs">
              <div className="p-3.5 rounded-[4px] bg-white/[0.03] border border-white/10">
                <div className="font-mono font-bold text-[#f8f9fa] mb-1">
                  01. MULTI-QR DECODE
                </div>
                <p className="text-[#f8f9fa]/65 leading-relaxed">
                  Extracts one or multiple QR codes from a single image without running
                  any embedded actions.
                </p>
              </div>
              <div className="p-3.5 rounded-[4px] bg-white/[0.03] border border-white/10">
                <div className="font-mono font-bold text-[#f8f9fa] mb-1">
                  02. URL FORENSICS
                </div>
                <p className="text-[#f8f9fa]/65 leading-relaxed">
                  Checks extracted URLs for Punycode, brand spoofing, shorteners, and
                  SSRF/redirect tricks.
                </p>
              </div>
              <div className="p-3.5 rounded-[4px] bg-white/[0.03] border border-white/10">
                <div className="font-mono font-bold text-[#f8f9fa] mb-1">
                  03. PAYMENT CHECK
                </div>
                <p className="text-[#f8f9fa]/65 leading-relaxed">
                  Inspects UPI and crypto URIs for payee name, address, amount, and
                  refund/prize lures.
                </p>
              </div>
            </div>
          </div>
        ) : scanResult.decodingStatus === "No QR Found" ? (
          <div className="border border-amber-500/30 rounded-[6px] bg-amber-500/10 p-6 space-y-2">
            <div className="font-mono text-xs uppercase font-bold text-amber-300">
              Decoding Status: No QR Code Detected
            </div>
            <p className="text-sm text-[#f8f9fa]/80 leading-relaxed">
              No readable QR code was found in this {scanResult.imageMetadata.width} ×{" "}
              {scanResult.imageMetadata.height} px image. Try cropping closer to the QR
              square or uploading a sharper screenshot.
            </p>
          </div>
        ) : (
          <div className="space-y-6">
            {/* Overall Summary Card */}
            {(() => {
              const overallUI = getVerdictUI(scanResult.overallVerdict);
              const OverallIcon = overallUI.icon;
              return (
                <div
                  className={`border rounded-[6px] p-6 space-y-3 ${overallUI.surfaceClass}`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5">
                      <OverallIcon
                        className={`w-5 h-5 shrink-0 ${overallUI.textClass}`}
                      />
                      <span
                        className={`font-display text-xl font-extrabold ${overallUI.textClass}`}
                      >
                        {scanResult.overallVerdict}
                      </span>
                      <span className="font-mono text-xs uppercase text-[#f8f9fa]/70">
                        · {scanResult.codesFound} QR Code
                        {scanResult.codesFound === 1 ? "" : "s"} Decoded
                      </span>
                    </div>
                    <div className="font-mono text-lg font-bold tabular-nums text-[#f8f9fa]">
                      {scanResult.overallRiskScore}
                      <span className="text-xs font-normal text-[#f8f9fa]/55">
                        {" "}
                        / 100
                      </span>
                    </div>
                  </div>

                  {scanResult.aiAdvisory && (
                    <p className="text-sm text-[#f8f9fa]/90 leading-relaxed">
                      {scanResult.aiAdvisory}
                    </p>
                  )}

                  <p className="text-xs font-mono text-amber-200/90 leading-relaxed">
                    {scanResult.merchantWarning}
                  </p>
                </div>
              );
            })()}

            {/* Individual QR Finding Cards */}
            {scanResult.findings.map((finding) => {
              const ui = getVerdictUI(finding.verdict);
              return (
                <div
                  key={finding.index}
                  className="border border-white/10 rounded-[6px] bg-[#0f1012]/90 overflow-hidden divide-y divide-white/10"
                >
                  <div className="p-5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-bold text-[#3b82f6]">
                          QR #{finding.index}
                        </span>
                        <span className="font-mono text-[11px] uppercase px-2 py-0.5 rounded bg-white/5 border border-white/15 text-[#f8f9fa]/85">
                          {DESTINATION_LABELS[finding.destinationType]}
                        </span>
                      </div>

                      <span
                        className={`font-mono text-xs uppercase font-bold px-2.5 py-1 rounded border ${ui.badgeClass}`}
                      >
                        {finding.verdict} · {finding.riskScore}/100
                      </span>
                    </div>

                    {/* Extracted Payload + Copy */}
                    <div>
                      <div className="flex items-center justify-between gap-2 mb-1.5">
                        <span className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/55 font-bold">
                          Extracted Content
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            handleCopyPayload(finding.rawPayload, finding.index)
                          }
                          className="inline-flex items-center gap-1 font-mono text-[11px] uppercase text-[#3b82f6] hover:text-blue-400 cursor-pointer"
                        >
                          {copiedIndex === finding.index ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                              <span>Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5" />
                              <span>Copy Extracted Text</span>
                            </>
                          )}
                        </button>
                      </div>
                      <div className="p-3 rounded-[4px] bg-white/[0.03] border border-white/10 font-mono text-xs text-[#f8f9fa]/90 break-all">
                        {finding.rawPayload}
                      </div>
                    </div>

                    {finding.contactSummary && (
                      <div className="text-xs text-[#f8f9fa]/80 bg-white/[0.02] border border-white/10 rounded p-3">
                        <strong className="font-mono uppercase text-[10px] text-[#f8f9fa]/55 mr-2">
                          Contact Details:
                        </strong>
                        {finding.contactSummary}
                      </div>
                    )}
                  </div>

                  {/* Payment QR Details */}
                  {finding.paymentDetails && (
                    <div className="p-5 space-y-3 bg-white/[0.02]">
                      <div className="flex items-center gap-2">
                        <CreditCard className="w-4 h-4 text-amber-400" />
                        <h3 className="font-mono text-xs uppercase tracking-wider font-bold text-[#f8f9fa]">
                          Payment URI Details ({finding.paymentDetails.scheme})
                        </h3>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
                        <div>
                          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                            Payee / Merchant Name
                          </div>
                          <div className="text-[#f8f9fa] font-semibold mt-0.5 break-words">
                            {finding.paymentDetails.payeeName || "(not provided)"}
                          </div>
                        </div>
                        <div>
                          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                            Payment Address
                          </div>
                          <div className="font-mono text-blue-300 mt-0.5 break-all">
                            {finding.paymentDetails.paymentAddress ||
                              "(not provided)"}
                          </div>
                        </div>
                        <div>
                          <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                            Amount &amp; Currency
                          </div>
                          <div className="font-mono text-[#f8f9fa] mt-0.5">
                            {finding.paymentDetails.amount
                              ? `${finding.paymentDetails.currency ?? ""} ${finding.paymentDetails.amount}`
                              : "User-entered (unspecified)"}
                          </div>
                        </div>
                        {finding.paymentDetails.description && (
                          <div className="sm:col-span-2 lg:col-span-3">
                            <div className="font-mono text-[10px] uppercase text-[#f8f9fa]/50">
                              Payment Description / Note
                            </div>
                            <div className="text-[#f8f9fa]/85 mt-0.5">
                              {finding.paymentDetails.description}
                            </div>
                          </div>
                        )}
                      </div>

                      <p className="text-xs text-amber-300/90 bg-amber-500/10 border border-amber-500/25 rounded p-2.5 leading-relaxed">
                        {finding.paymentDetails.verificationWarning}
                      </p>
                    </div>
                  )}

                  {/* URL Security Findings (Reuse WebsiteIntelligencePanel) */}
                  {finding.urlInspection && (
                    <WebsiteIntelligencePanel
                      urlInspections={[finding.urlInspection]}
                    />
                  )}

                  {/* Warning Cards & Recommendations */}
                  <div className="p-5 space-y-4">
                    {finding.indicators.length > 0 && (
                      <div className="space-y-2">
                        <h3 className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold">
                          Security Warning Cards ({finding.indicators.length})
                        </h3>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                          {finding.indicators.map((ind, iIdx) => (
                            <div
                              key={iIdx}
                              className="p-3 rounded-[4px] bg-white/[0.03] border border-white/10 space-y-1"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-xs font-semibold text-[#f8f9fa]">
                                  {ind.label}
                                </span>
                                <span
                                  className={`font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border ${
                                    ind.severity === "High"
                                      ? "bg-red-500/10 border-red-500/30 text-red-400"
                                      : ind.severity === "Medium"
                                        ? "bg-amber-500/10 border-amber-500/30 text-amber-300"
                                        : "bg-white/5 border-white/15 text-[#f8f9fa]/65"
                                  }`}
                                >
                                  {ind.severity}
                                </span>
                              </div>
                              <p className="text-xs text-[#f8f9fa]/70 leading-relaxed">
                                {ind.detail}
                              </p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <div>
                      <h3 className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 font-bold mb-1.5">
                        Safety Recommendations
                      </h3>
                      <ul className="space-y-1 text-xs text-[#f8f9fa]/75 leading-relaxed">
                        {finding.recommendations.map((rec, rIdx) => (
                          <li key={rIdx}>• {rec}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
};
