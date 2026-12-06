/**
 * Shared TypeScript contracts for ScamShield AI (VerityCheck) client and server.
 * New explainability and website intelligence fields are optional on existing
 * interfaces so legacy records stored in browser localStorage remain compatible.
 */

export type InputChannel = "message" | "email" | "url" | "offer" | "screenshot";

export type RiskVerdict = "Safe" | "Low Risk" | "Suspicious" | "High Risk";

/** Certainty of the assessment based on available context (distinct from riskScore). */
export type ConfidenceLevel = "Low" | "Medium" | "High";

/** Concreteness and quantity of observable indicators supporting the verdict. */
export type EvidenceStrength = "Weak" | "Moderate" | "Strong";

/** Supported analysis & explanation languages for multilingual scam detection. */
export type SupportedLanguageCode = "en" | "hi" | "kn" | "ta" | "te";

export type InputLanguagePreference = "auto" | SupportedLanguageCode;

export interface LanguageDetectionResult {
  detectedLanguage: string;
  primaryLanguageCode: SupportedLanguageCode;
  confidence: ConfidenceLevel;
  isMixedLanguage: boolean;
  scriptsObserved: string[];
  regionalScamTermsFound: string[];
}

export interface RedFlag {
  title: string;
  category:
    | "Urgency & Pressure"
    | "Sender & Domain"
    | "Financial Request"
    | "Link & Redirect"
    | "Linguistic & Social Engineering"
    | "Too Good to Be True"
    | string;
  severity: "High" | "Medium" | "Low";
  excerpt: string;
  /** Optional translated gloss of the original verbatim excerpt when explanation language differs. */
  translatedExcerpt?: string;
  explanation: string;
  /** Associated psychological manipulation technique, if applicable. */
  tactic?: string;
}

export interface PsychologicalTactic {
  technique: string;
  evidence: string;
  explanation: string;
  severity: "High" | "Medium" | "Low";
}

export interface RiskFactorBreakdown {
  factor: string;
  signal: "Detected" | "Not Detected" | "Mitigating";
  points: number;
  rationale: string;
}

export interface ActionStep {
  priority: "Immediate" | "Recommended" | "Verification";
  action: string;
  detail: string;
}

export interface UrlIndicator {
  code: string;
  label: string;
  severity: "High" | "Medium" | "Low";
  detail: string;
}

/** PSL-aware structural breakdown of a parsed URL. */
export interface DomainStructure {
  scheme: string;
  subdomain: string;
  domainLabel: string;
  publicSuffix: string;
  registeredDomain: string;
  port: string;
  path: string;
  queryKeys: string[];
  isIpAddress: boolean;
  isPunycode: boolean;
  unicodeHostname?: string;
  subdomainDepth: number;
}

export type ThreatProviderStatus =
  | "Match Found"
  | "No Match Found"
  | "Not Verified"
  | "Unknown"
  | "Blocked (Unsafe Destination)"
  | "Unavailable";

export interface ThreatProviderCheck {
  provider: string;
  status: ThreatProviderStatus;
  summary: string;
}

/** Aggregated optional threat intelligence checks; never reports "Safe" on unverified lookups. */
export interface ThreatIntelligenceReport {
  overallStatus: "Malicious" | "Suspicious" | "Unverified" | "Unknown";
  safeBrowsing: ThreatProviderCheck;
  dns: {
    status: ThreatProviderStatus;
    hasA: boolean;
    hasAAAA: boolean;
    hasMX: boolean;
    hasTXT: boolean;
    summary: string;
  };
  registration: {
    status: ThreatProviderStatus;
    registrar?: string;
    createdAt?: string;
    expiresAt?: string;
    summary: string;
  };
  certificate: {
    status: ThreatProviderStatus;
    issuer?: string;
    validFrom?: string;
    validTo?: string;
    subjectAltNamesCount?: number;
    summary: string;
  };
  localFeed: ThreatProviderCheck;
}

export interface RedirectHop {
  hop: number;
  url: string;
  hostname: string;
  registeredDomain: string;
  statusCode?: number;
  blockedReason?: string;
}

export interface RedirectAnalysis {
  status:
    | "Completed"
    | "Blocked (SSRF Protection)"
    | "Not Checked"
    | "Unavailable"
    | "Timeout";
  hops: RedirectHop[];
  finalUrl?: string;
  finalRegisteredDomain?: string;
  crossDomainRedirect: boolean;
  summary: string;
}

export interface BrandImpersonationResult {
  detected: boolean;
  suspectedBrands: string[];
  reason: string;
}

/** Result of deterministic + optional hardened website intelligence inspection. */
export interface UrlInspection {
  rawUrl: string;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  registeredDomain: string;
  subdomain: string;
  tld: string;
  pathAndQuery: string;
  flags: string[];
  riskScore?: number;
  verdict?: RiskVerdict;
  domainStructure?: DomainStructure;
  indicators?: UrlIndicator[];
  brandImpersonation?: BrandImpersonationResult;
  ssrfBlocked?: boolean;
  ssrfReason?: string;
  threatIntelligence?: ThreatIntelligenceReport;
  redirectAnalysis?: RedirectAnalysis;
  recommendations?: string[];
}

export interface ScamAnalysis {
  verdict: RiskVerdict;
  riskScore: number;
  riskScoreExplanation?: string;
  confidence?: ConfidenceLevel;
  confidenceReason?: string;
  evidenceStrength?: EvidenceStrength;
  scamCategory: string;
  impersonatedEntity: string;
  summary: string;
  redFlags: RedFlag[];
  psychologicalTactics?: PsychologicalTactic[];
  riskBreakdown?: RiskFactorBreakdown[];
  safetySignals: string[];
  actionSteps: ActionStep[];
  verificationChecklist: string[];
  safeReplyDraft: string;
  /** Detected source language metadata (script + code-mixed awareness). */
  languageInfo?: LanguageDetectionResult;
  /** Chosen language for explanations and safety instructions. */
  explanationLanguage?: SupportedLanguageCode;
  /** Translated view of the submitted content when explanation language differs from original. */
  translatedSubmission?: string;
  /** Advisory reminder when AI-translated guidance is shown. */
  translationCaveat?: string;
}

export interface AnalysisRecord {
  id: string;
  channel: InputChannel;
  content: string;
  senderInfo?: string;
  subject?: string;
  hasScreenshot?: boolean;
  analysis: ScamAnalysis;
  urlInspections: UrlInspection[];
  emailForensics?: EmailForensicReport;
  analyzedAt: string;
}

export interface SampleScenario {
  id: string;
  label: string;
  channel: InputChannel;
  senderInfo?: string;
  subject?: string;
  content: string;
  description: string;
}

/** Selectable scam incident scenarios in the Scam Recovery Assistant. */
export type IncidentType =
  | "clicked_link"
  | "entered_password"
  | "shared_otp"
  | "shared_banking"
  | "transferred_money"
  | "installed_app"
  | "shared_screen"
  | "shared_documents"
  | "blackmail_threat"
  | "unsure";

export type IncidentSeverity = "Informational" | "Moderate" | "High" | "Critical";

export interface IncidentRecoveryStep {
  id: string;
  task: string;
  priority: "Immediate" | "Urgent" | "Recommended" | "Verification";
  reason: string;
  completed: boolean;
}

export interface ReportingResource {
  label: string;
  contact: string;
  url?: string;
  detail: string;
}

export interface IncidentInput {
  incidentTypes: IncidentType[];
  description: string;
  timeSinceIncident: string;
  sharedInfoTypes: string[];
  moneyTransferred: "yes" | "no" | "unsure";
  stillHasAccountAccess: "yes" | "no" | "unsure";
  attackerHasDeviceAccess: "yes" | "no" | "unsure";
  countryRegion?: string;
  actionsAlreadyTaken?: string;
  relatedAssessmentSummary?: string;
}

export interface IncidentResponsePlan {
  severity: IncidentSeverity;
  severityReason: string;
  summary: string;
  reassuranceNote: string;
  followUpQuestions: string[];
  recoveryChecklist: IncidentRecoveryStep[];
  evidenceToPreserve: string[];
  reportingResources: ReportingResource[];
  disclaimer: string;
  generatedAt: string;
}

export interface EmailAttachmentMetadata {
  filename: string;
  mimeType?: string;
  sizeBytes?: number;
}

export interface EmailForensicInput {
  displayName?: string;
  senderAddress?: string;
  replyToAddress?: string;
  rawHeaders?: string;
  rawEmailSource?: string;
  attachments?: EmailAttachmentMetadata[];
}

export type EmailAuthStatus =
  | "Pass"
  | "Fail"
  | "Neutral"
  | "None"
  | "Unknown"
  | "Not Provided";

export interface EmailAuthResult {
  mechanism: "SPF" | "DKIM" | "DMARC";
  status: EmailAuthStatus;
  evidence: string;
}

export interface AttachmentWarning {
  filename: string;
  extension: string;
  mimeType?: string;
  sizeBytes?: number;
  riskLevel: "High" | "Medium" | "Low";
  warnings: string[];
}

export interface EmailForensicReport {
  senderIdentity: {
    displayName: string;
    senderAddress: string;
    senderDomain: string;
    replyToAddress: string;
    replyToDomain: string;
    replyToMismatch: boolean;
    displayNameImpersonation: boolean;
    domainIssues: string[];
    summary: string;
  };
  authentication: {
    results: EmailAuthResult[];
    rawAuthenticationResults?: string;
    returnPath?: string;
    messageId?: string;
    replyToHeader?: string;
    receivedHopCount: number;
    receivedSummary: string[];
    caveatNote: string;
  };
  attachments: AttachmentWarning[];
  headerFlags: string[];
  extractedSubject?: string;
  extractedBodyPreview?: string;
  parsedFromRawSource: boolean;
}

export type QrDestinationType =
  | "url"
  | "payment_uri"
  | "contact"
  | "wifi"
  | "plain_text"
  | "other";

export interface QrIndicator {
  label: string;
  severity: "High" | "Medium" | "Low";
  detail: string;
}

export interface QrPaymentDetails {
  scheme: string;
  payeeName?: string;
  paymentAddress?: string;
  merchantCode?: string;
  amount?: string;
  currency?: string;
  description?: string;
  verificationWarning: string;
  suspiciousIndicators: QrIndicator[];
}

export interface QrCodeFinding {
  index: number;
  rawPayload: string;
  destinationType: QrDestinationType;
  riskScore: number;
  verdict: RiskVerdict;
  urlInspection?: UrlInspection;
  paymentDetails?: QrPaymentDetails;
  contactSummary?: string;
  indicators: QrIndicator[];
  recommendations: string[];
}

export interface QrScanResult {
  decodingStatus: "Decoded" | "No QR Found" | "Invalid Image";
  imageMetadata: {
    mimeType: string;
    width: number;
    height: number;
    sizeBytes: number;
  };
  codesFound: number;
  findings: QrCodeFinding[];
  overallRiskScore: number;
  overallVerdict: RiskVerdict;
  merchantWarning: string;
  aiAdvisory?: string;
}
