import React, { useRef, useState } from "react";
import {
  MessageSquareWarning,
  Mail,
  Globe,
  Tag,
  Image as ImageIcon,
  Upload,
  X,
  SearchCheck,
  RotateCcw,
  ChevronDown,
  ChevronUp,
  Paperclip,
  Plus,
} from "lucide-react";
import {
  EmailAttachmentMetadata,
  EmailForensicInput,
  InputChannel,
  InputLanguagePreference,
  SampleScenario,
  SupportedLanguageCode,
} from "../types";
import { SAMPLE_SCENARIOS } from "../data/scamReference";

interface UploadedImage {
  mimeType: string;
  data: string;
  previewUrl: string;
  name: string;
}

interface SubmissionPanelProps {
  channel: InputChannel;
  onChannelChange: (channel: InputChannel) => void;
  content: string;
  onContentChange: (value: string) => void;
  senderInfo: string;
  onSenderInfoChange: (value: string) => void;
  subject: string;
  onSubjectChange: (value: string) => void;
  image: UploadedImage | null;
  onImageChange: (img: UploadedImage | null) => void;
  emailMeta?: EmailForensicInput;
  onEmailMetaChange?: (meta: EmailForensicInput) => void;
  inputLanguage?: InputLanguagePreference;
  onInputLanguageChange?: (lang: InputLanguagePreference) => void;
  explanationLanguage?: SupportedLanguageCode;
  onExplanationLanguageChange?: (lang: SupportedLanguageCode) => void;
  onLoadScenario: (scenario: SampleScenario) => void;
  onSubmit: () => void;
  onClear: () => void;
  isAnalyzing: boolean;
  errorMessage: string | null;
}

const CHANNEL_TABS: Array<{
  id: InputChannel;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "message", label: "MSG", icon: MessageSquareWarning },
  { id: "email", label: "EMAIL", icon: Mail },
  { id: "url", label: "URL", icon: Globe },
  { id: "offer", label: "OFFER", icon: Tag },
  { id: "screenshot", label: "IMG", icon: ImageIcon },
];

const PLACEHOLDERS: Record<InputChannel, string> = {
  message:
    "Paste the suspicious SMS, WhatsApp, Telegram, or social DM text here...",
  email:
    "Paste the full email body here. Include any links or payment instructions mentioned...",
  url: "Enter the full website URL or link (e.g., https://account-verify-support.xyz/login)...",
  offer:
    "Paste the job offer, giveaway notice, rental listing, or marketplace message here...",
  screenshot:
    "Optional: add context about where you saw this screenshot (e.g., 'Received by text this morning')...",
};

/**
 * Left-hand submission form supporting 5 input channels (MSG, EMAIL, URL, OFFER, IMG),
 * optional sender/subject context, screenshot Base64 upload (PNG/JPEG/WebP <= 5 MB),
 * and quick-load test scenarios.
 */
export const SubmissionPanel: React.FC<SubmissionPanelProps> = ({
  channel,
  onChannelChange,
  content,
  onContentChange,
  senderInfo,
  onSenderInfoChange,
  subject,
  onSubjectChange,
  image,
  onImageChange,
  emailMeta,
  onEmailMetaChange,
  inputLanguage = "auto",
  onInputLanguageChange,
  explanationLanguage = "en",
  onExplanationLanguageChange,
  onLoadScenario,
  onSubmit,
  onClear,
  isAnalyzing,
  errorMessage,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const attachmentMetaInputRef = useRef<HTMLInputElement | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [showAdvancedEmail, setShowAdvancedEmail] = useState(false);
  const [manualAttachmentName, setManualAttachmentName] = useState("");
  const [manualAttachmentMime, setManualAttachmentMime] = useState("");

  /** Validates screenshot MIME type and 5 MB limit, then extracts raw Base64 for the backend API. */
  const handleFile = (file: File) => {
    setUploadError(null);
    const allowed = ["image/png", "image/jpeg", "image/webp"];
    if (!allowed.includes(file.type)) {
      setUploadError("Please upload a PNG, JPEG, or WebP image.");
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setUploadError("Image must be 5 MB or smaller.");
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      const commaIndex = result.indexOf(",");
      if (commaIndex === -1) {
        setUploadError("Unable to read image file.");
        return;
      }
      // Strip the `data:<mime>;base64,` prefix because Gemini inlineData expects raw Base64.
      const base64Data = result.slice(commaIndex + 1);
      onImageChange({
        mimeType: file.type,
        data: base64Data,
        previewUrl: result,
        name: file.name,
      });
    };
    reader.readAsDataURL(file);
  };

  /** Accepts the first dropped file from the screenshot dropzone. */
  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      handleFile(file);
    }
  };

  /** Supports Ctrl/Cmd + Enter keyboard submission inside text inputs. */
  const handleKeyDown = (
    e: React.KeyboardEvent<HTMLTextAreaElement | HTMLInputElement>
  ) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && !isAnalyzing) {
      e.preventDefault();
      onSubmit();
    }
  };

  const hasEmailMetaPayload = Boolean(
    channel === "email" &&
      (emailMeta?.rawEmailSource?.trim() ||
        emailMeta?.rawHeaders?.trim() ||
        emailMeta?.senderAddress?.trim() ||
        (emailMeta?.attachments?.length ?? 0) > 0)
  );
  const isOverContentLimit = content.length > 15000;
  const canSubmit =
    (content.trim().length > 0 || image !== null || hasEmailMetaPayload) &&
    !isOverContentLimit &&
    !isAnalyzing;

  const updateEmailMeta = (patch: Partial<EmailForensicInput>) => {
    if (!onEmailMetaChange) return;
    onEmailMetaChange({ ...(emailMeta ?? {}), ...patch });
  };

  const handleAddAttachmentMeta = (att: EmailAttachmentMetadata) => {
    const existing = emailMeta?.attachments ?? [];
    updateEmailMeta({ attachments: [...existing, att].slice(0, 10) });
  };

  const handleRemoveAttachmentMeta = (index: number) => {
    const existing = emailMeta?.attachments ?? [];
    updateEmailMeta({
      attachments: existing.filter((_, idx) => idx !== index),
    });
  };

  return (
    <section
      aria-label="Submit content for scam analysis"
      className="flex flex-col"
    >
      <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-2">
        Analysis Interface
      </span>
      <h1 className="font-display text-3xl sm:text-[2.5rem] font-extrabold leading-[0.95] tracking-[-0.05em] text-[#f8f9fa] mb-4">
        Inspect suspicious content
      </h1>
      <p className="text-sm text-[#f8f9fa]/65 leading-relaxed mb-7">
        Paste a message, email, website link, offer, or screenshot to identify scam
        indicators and get clear next steps.
      </p>

      {/* 5-Column Channel Tab Strip */}
      <div
        role="tablist"
        aria-label="Content type"
        className="grid grid-cols-5 gap-1 p-1 bg-white/10 rounded-[4px] mb-5"
      >
        {CHANNEL_TABS.map((tab) => {
          const Icon = tab.icon;
          const active = channel === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => onChannelChange(tab.id)}
              className={`flex flex-col items-center justify-center gap-1 px-1 py-2 font-mono text-[11px] uppercase tracking-wider rounded-[2px] transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#3b82f6] ${
                active
                  ? "bg-[#0f1012] text-[#f8f9fa] font-bold"
                  : "text-[#f8f9fa]/60 hover:text-[#f8f9fa]"
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Multilingual Input & Explanation Language Selectors */}
      {(onInputLanguageChange || onExplanationLanguageChange) && (
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mb-5">
          {onInputLanguageChange && (
            <div>
              <label
                htmlFor="input-language-select"
                className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-1.5"
              >
                Content Language
              </label>
              <select
                id="input-language-select"
                value={inputLanguage}
                onChange={(e) =>
                  onInputLanguageChange(
                    e.target.value as InputLanguagePreference
                  )
                }
                className="w-full px-3 py-2 text-xs bg-[#16181b] border border-white/15 rounded-[4px] text-[#f8f9fa] focus:outline-none focus:border-[#3b82f6]"
              >
                <option value="auto">Auto-detect (incl. Code-Mixed)</option>
                <option value="en">English</option>
                <option value="hi">Hindi / Hinglish</option>
                <option value="kn">Kannada / Kannada-English</option>
                <option value="ta">Tamil / Tamil-English</option>
                <option value="te">Telugu / Telugu-English</option>
              </select>
            </div>
          )}

          {onExplanationLanguageChange && (
            <div>
              <label
                htmlFor="explanation-language-select"
                className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-1.5"
              >
                Explanation Language
              </label>
              <select
                id="explanation-language-select"
                value={explanationLanguage}
                onChange={(e) =>
                  onExplanationLanguageChange(
                    e.target.value as SupportedLanguageCode
                  )
                }
                className="w-full px-3 py-2 text-xs bg-[#16181b] border border-white/15 rounded-[4px] text-[#f8f9fa] focus:outline-none focus:border-[#3b82f6]"
              >
                <option value="en">English</option>
                <option value="hi">Hindi (हिन्दी)</option>
                <option value="kn">Kannada (ಕನ್ನಡ)</option>
                <option value="ta">Tamil (தமிழ்)</option>
                <option value="te">Telugu (తెలుగు)</option>
              </select>
            </div>
          )}
        </div>
      )}

      {/* Optional Metadata Inputs for Email / Message / Offer */}
      {(channel === "email" || channel === "message" || channel === "offer") && (
        <div className="space-y-4 mb-5">
          <div>
            <label
              htmlFor="sender-info"
              className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-1.5"
            >
              {channel === "message"
                ? "Sender Info (Optional)"
                : "Sender Email or Contact (Optional)"}
            </label>
            <input
              id="sender-info"
              type="text"
              value={senderInfo}
              onChange={(e) => onSenderInfoChange(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder={
                channel === "message"
                  ? "e.g. +1 (833) 555-0194 or @support_desk"
                  : "e.g. security@company-verify.xyz"
              }
              className="w-full px-3.5 py-2.5 text-sm font-mono bg-white/[0.03] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 focus:outline-none focus:border-[#3b82f6]"
            />
          </div>

          {(channel === "email" || channel === "offer") && (
            <div>
              <label
                htmlFor="subject-line"
                className="block font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold mb-1.5"
              >
                {channel === "email"
                  ? "Subject Line (Optional)"
                  : "Offer Headline (Optional)"}
              </label>
              <input
                id="subject-line"
                type="text"
                value={subject}
                onChange={(e) => onSubjectChange(e.target.value)}
                onKeyDown={handleKeyDown}
                placeholder={
                  channel === "email"
                    ? "e.g. Urgent: Verify your account within 24 hours"
                    : "e.g. Remote Data Entry Specialist - $48/hr"
                }
                className="w-full px-3.5 py-2.5 text-sm bg-white/[0.03] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 focus:outline-none focus:border-[#3b82f6]"
              />
            </div>
          )}

          {channel === "email" && onEmailMetaChange && (
            <div className="border border-white/10 rounded-[4px] bg-white/[0.02] p-3 space-y-3">
              <button
                type="button"
                aria-expanded={showAdvancedEmail}
                aria-controls="advanced-email-forensics-fields"
                onClick={() => setShowAdvancedEmail((prev) => !prev)}
                className="w-full flex items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6] rounded"
              >
                <span>
                  Email Headers, Reply-To &amp; Attachments (Optional)
                </span>
                {showAdvancedEmail ? (
                  <ChevronUp className="w-3.5 h-3.5" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5" />
                )}
              </button>

              {showAdvancedEmail && (
                <div
                  id="advanced-email-forensics-fields"
                  className="space-y-3 pt-2 border-t border-white/10"
                >
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label
                        htmlFor="email-display-name"
                        className="block font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 mb-1"
                      >
                        Display Name
                      </label>
                      <input
                        id="email-display-name"
                        type="text"
                        value={emailMeta?.displayName ?? ""}
                        onChange={(e) =>
                          updateEmailMeta({ displayName: e.target.value })
                        }
                        placeholder="e.g. PayPal Security"
                        className="w-full px-3 py-2 text-xs bg-[#0f1012] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 focus:outline-none focus:border-[#3b82f6]"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="email-reply-to"
                        className="block font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 mb-1"
                      >
                        Reply-To Address
                      </label>
                      <input
                        id="email-reply-to"
                        type="text"
                        value={emailMeta?.replyToAddress ?? ""}
                        onChange={(e) =>
                          updateEmailMeta({ replyToAddress: e.target.value })
                        }
                        placeholder="e.g. claims@other-domain.xyz"
                        className="w-full px-3 py-2 text-xs font-mono bg-[#0f1012] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 focus:outline-none focus:border-[#3b82f6]"
                      />
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="email-raw-headers"
                      className="block font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60 mb-1"
                    >
                      Raw Headers or Pasted Email Source (No Gmail Login Needed)
                    </label>
                    <textarea
                      id="email-raw-headers"
                      rows={4}
                      value={emailMeta?.rawEmailSource ?? ""}
                      onChange={(e) =>
                        updateEmailMeta({ rawEmailSource: e.target.value })
                      }
                      placeholder="Paste Authentication-Results, SPF/DKIM/DMARC, Received, Return-Path headers or full raw email source..."
                      className="w-full px-3 py-2 text-xs font-mono bg-[#0f1012] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 resize-y focus:outline-none focus:border-[#3b82f6]"
                    />
                  </div>

                  {/* Metadata-only Attachment Inspector */}
                  <div className="space-y-2 pt-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] uppercase tracking-wider text-[#f8f9fa]/60">
                        Attachment Metadata (Never Executed)
                      </span>
                      <button
                        type="button"
                        onClick={() => attachmentMetaInputRef.current?.click()}
                        className="inline-flex items-center gap-1 font-mono text-[10px] uppercase text-[#3b82f6] hover:text-blue-400 cursor-pointer"
                      >
                        <Paperclip className="w-3 h-3" />
                        <span>Read File Metadata</span>
                      </button>
                      <input
                        ref={attachmentMetaInputRef}
                        type="file"
                        className="sr-only"
                        onChange={(e) => {
                          const file = e.target.files?.[0];
                          if (file) {
                            handleAddAttachmentMeta({
                              filename: file.name,
                              mimeType: file.type || undefined,
                              sizeBytes: file.size,
                            });
                          }
                          e.target.value = "";
                        }}
                      />
                    </div>

                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        aria-label="Attachment filename"
                        value={manualAttachmentName}
                        onChange={(e) => setManualAttachmentName(e.target.value)}
                        placeholder="Filename (e.g. invoice.pdf.exe)"
                        className="flex-1 px-2.5 py-1.5 text-xs font-mono bg-[#0f1012] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/40 focus:outline-none focus:border-[#3b82f6]"
                      />
                      <input
                        type="text"
                        aria-label="Attachment MIME type (optional)"
                        value={manualAttachmentMime}
                        onChange={(e) => setManualAttachmentMime(e.target.value)}
                        placeholder="MIME (optional)"
                        className="w-28 px-2.5 py-1.5 text-xs font-mono bg-[#0f1012] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/40 focus:outline-none focus:border-[#3b82f6]"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          if (!manualAttachmentName.trim()) return;
                          handleAddAttachmentMeta({
                            filename: manualAttachmentName.trim(),
                            mimeType: manualAttachmentMime.trim() || undefined,
                          });
                          setManualAttachmentName("");
                          setManualAttachmentMime("");
                        }}
                        className="px-2.5 py-1.5 bg-white/10 hover:bg-white/15 rounded-[4px] text-xs font-mono text-[#f8f9fa] cursor-pointer"
                        aria-label="Add attachment metadata"
                      >
                        <Plus className="w-3.5 h-3.5" />
                      </button>
                    </div>

                    {(emailMeta?.attachments?.length ?? 0) > 0 && (
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {emailMeta?.attachments?.map((att, aIdx) => (
                          <span
                            key={aIdx}
                            className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-white/[0.05] border border-white/15 font-mono text-[11px] text-[#f8f9fa]/85"
                          >
                            <span>{att.filename}</span>
                            <button
                              type="button"
                              onClick={() => handleRemoveAttachmentMeta(aIdx)}
                              className="text-[#f8f9fa]/50 hover:text-red-400 cursor-pointer"
                              aria-label={`Remove ${att.filename}`}
                            >
                              <X className="w-3 h-3" />
                            </button>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Main Content Payload */}
      <div className="mb-5">
        <div className="flex items-center justify-between mb-1.5">
          <label
            htmlFor="scam-content-input"
            className="font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold"
          >
            {channel === "url"
              ? "Target URL Payload"
              : channel === "screenshot"
                ? "Context Payload (Optional)"
                : "Content Payload"}
          </label>
          <span
            className={`font-mono text-[11px] tabular-nums ${
              isOverContentLimit ? "text-red-400 font-bold" : "text-[#f8f9fa]/55"
            }`}
          >
            {content.length.toLocaleString()} / 15,000
          </span>
        </div>

        {channel === "url" ? (
          <input
            id="scam-content-input"
            type="text"
            value={content}
            onChange={(e) => onContentChange(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={PLACEHOLDERS.url}
            className="w-full px-3.5 py-3 text-sm font-mono bg-white/[0.03] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/35 focus:outline-none focus:border-[#3b82f6]"
          />
        ) : (
          <textarea
            id="scam-content-input"
            aria-describedby="content-limit-helper"
            rows={channel === "screenshot" ? 3 : 6}
            value={content}
            onChange={(e) => onContentChange(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={PLACEHOLDERS[channel]}
            className="w-full px-3.5 py-3 text-sm leading-relaxed bg-white/[0.03] border border-white/10 rounded-[4px] text-[#f8f9fa] placeholder:text-[#f8f9fa]/40 resize-y focus:outline-none focus:border-[#3b82f6]"
          />
        )}
        <p id="content-limit-helper" className="sr-only">
          Maximum 15,000 characters. Press Control Enter or Command Enter to analyze.
        </p>
        {isOverContentLimit && (
          <p role="alert" className="mt-1.5 text-xs text-red-400">
            Submission text exceeds the 15,000-character limit. Please shorten it before analyzing.
          </p>
        )}
      </div>

      {/* Screenshot Upload Zone */}
      <div className="mb-4">
        <div className="flex items-center justify-between mb-1.5">
          <span className="font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold">
            {channel === "screenshot"
              ? "Screenshot File"
              : "Attach Screenshot (Optional)"}
          </span>
          {image && (
            <button
              type="button"
              onClick={() => onImageChange(null)}
              className="font-mono text-[11px] uppercase text-[#f8f9fa]/65 hover:text-red-400 inline-flex items-center gap-1 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
              Remove
            </button>
          )}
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

        {image ? (
          <div className="border border-white/15 rounded-[4px] p-3 bg-white/[0.03] flex items-center gap-3">
            <img
              src={image.previewUrl}
              alt="Uploaded suspicious content screenshot"
              className="w-14 h-14 object-cover rounded-[2px] border border-white/10 shrink-0 bg-[#0f1012]"
            />
            <div className="min-w-0 flex-1">
              <p className="text-sm font-medium text-[#f8f9fa] truncate">
                {image.name}
              </p>
              <p className="font-mono text-[11px] text-[#f8f9fa]/55 mt-0.5">
                READY FOR VISUAL INSPECTION
              </p>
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
            className={`border border-dashed rounded-[4px] px-4 py-5 text-center cursor-pointer transition-colors ${
              isDragging
                ? "border-[#3b82f6] bg-[#3b82f6]/10"
                : "border-white/15 bg-white/[0.02] hover:bg-white/[0.04] hover:border-white/25"
            }`}
          >
            <Upload className="w-4 h-4 text-[#f8f9fa]/55 mx-auto mb-1.5" />
            <p className="text-xs text-[#f8f9fa]/75">
              Click to upload or drag a screenshot here
            </p>
            <p className="font-mono text-[10px] text-[#f8f9fa]/45 mt-1">
              PNG, JPEG, or WebP up to 5 MB
            </p>
          </div>
        )}

        {uploadError && (
          <p className="mt-1.5 text-xs text-red-400">{uploadError}</p>
        )}
      </div>

      {errorMessage && (
        <div
          role="alert"
          className="mb-3 px-3.5 py-2.5 rounded-[4px] border border-red-500/30 bg-red-500/10 text-xs text-red-300 leading-relaxed"
        >
          {errorMessage}
        </div>
      )}

      {/* Primary Action Buttons */}
      <div className="flex items-center gap-2.5 mt-1">
        <button
          type="button"
          onClick={onSubmit}
          disabled={!canSubmit}
          className="flex-1 inline-flex items-center justify-center gap-2.5 px-4 py-3.5 text-xs font-mono font-bold uppercase tracking-wider text-white bg-[#3b82f6] hover:bg-[#2563eb] disabled:bg-white/10 disabled:text-[#f8f9fa]/40 disabled:cursor-not-allowed rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6]"
        >
          <SearchCheck className="w-4 h-4 shrink-0" />
          <span>{isAnalyzing ? "Analyzing Content..." : "Analyze Risk"}</span>
        </button>

        {(content || senderInfo || subject || image || hasEmailMetaPayload) && (
          <button
            type="button"
            onClick={onClear}
            disabled={isAnalyzing}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-3.5 text-xs font-mono uppercase tracking-wider text-[#f8f9fa]/80 bg-white/[0.04] border border-white/10 hover:bg-white/10 rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <RotateCcw className="w-3.5 h-3.5 shrink-0" />
            <span>Clear</span>
          </button>
        )}
      </div>

      <p className="text-xs text-[#f8f9fa]/55 mt-4 leading-relaxed">
        Submissions are analyzed on demand without opening external links or notifying
        senders. Press Ctrl/Cmd + Enter to submit.
      </p>

      {/* Quick Test Scenarios */}
      <div className="mt-7 pt-6 border-t border-white/10">
        <span className="font-mono text-[10px] uppercase tracking-[0.15em] text-[#f8f9fa]/60 font-bold block mb-3">
          Quick Test Scenarios
        </span>
        <div className="flex flex-wrap gap-2">
          {SAMPLE_SCENARIOS.map((scenario) => (
            <button
              key={scenario.id}
              type="button"
              onClick={() => onLoadScenario(scenario)}
              className="px-3 py-1.5 text-xs font-medium text-[#f8f9fa]/75 hover:text-[#f8f9fa] bg-white/10 hover:bg-white/15 rounded-full transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              title={scenario.description}
            >
              {scenario.label}
            </button>
          ))}
        </div>
      </div>
    </section>
  );
};
