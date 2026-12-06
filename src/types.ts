/**
 * Shared TypeScript contracts for ScamShield AI (VerityCheck) client and server.
 * New explainability fields are optional on ScamAnalysis/RedFlag so legacy
 * records stored in browser localStorage remain backward compatible.
 */

export type InputChannel = "message" | "email" | "url" | "offer" | "screenshot";

export type RiskVerdict = "Safe" | "Low Risk" | "Suspicious" | "High Risk";

/** Certainty of the assessment based on available context (distinct from riskScore). */
export type ConfidenceLevel = "Low" | "Medium" | "High";

/** Concreteness and quantity of observable indicators supporting the verdict. */
export type EvidenceStrength = "Weak" | "Moderate" | "Strong";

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

/** Result of deterministic, non-fetching URL syntax and domain inspection. */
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
