/**
 * Reproducible Benchmark Evaluation Runner for VerityCheck / ScamShield AI.
 *
 * Submits curated test cases through the actual VerityCheck analysis pipeline
 * (`extractUrls`, `inspectSenderInfo`, `analyzeEmailForensics`, `detectSubmissionLanguage`,
 * `buildAnalysisPrompt`, and `validateAndCalibrateAnalysis` — plus live or injected AI
 * inference when configured), computes real confusion-matrix and binary detection
 * metrics, checks evidence consistency, and identifies failure/weakness patterns.
 *
 * Never hardcodes benchmark scores or mislabels a synthetic sample dataset as a
 * population study.
 */
import { performance } from "node:perf_hooks";
import type { AiClientLike } from "../server.ts";
import {
  SYSTEM_INSTRUCTION,
  analysisResponseSchema,
  buildAnalysisPrompt,
  deriveVerdictFromScore,
  extractUrls,
  inspectSenderInfo,
  validateAndCalibrateAnalysis,
} from "../server/analysisEngine.ts";
import { analyzeEmailForensics } from "../server/emailForensics.ts";
import { detectSubmissionLanguage } from "../server/multilingualDetector.ts";
import type { ConfidenceLevel, RiskVerdict, ScamAnalysis } from "../src/types.ts";
import {
  BENCHMARK_DATASET,
  BENCHMARK_DATASET_VERSION,
  type BenchmarkCategory,
  type BenchmarkTestCase,
} from "../evaluation/benchmarkDataset.ts";

export type EvaluationMode = "deterministic" | "live";

export interface CaseEvaluationResult {
  id: string;
  title: string;
  benchmarkCategory: BenchmarkCategory;
  channel: BenchmarkTestCase["channel"];
  expectedVerdict: RiskVerdict;
  expectedThreat: boolean;
  expectedRiskRange: { min: number; max: number };
  actualVerdict: RiskVerdict;
  actualRiskScore: number;
  actualConfidence: ConfidenceLevel;
  predictedThreat: boolean;
  exactVerdictMatch: boolean;
  withinRiskRange: boolean;
  binaryMatch: boolean;
  evidenceConsistent: boolean;
  evidenceMismatchReasons: string[];
  responseTimeMs: number;
  summary: string;
}

export interface ConfusionMatrixCounts {
  truePositive: number;
  falsePositive: number;
  trueNegative: number;
  falseNegative: number;
}

export interface EvaluationMetrics {
  totalCases: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  falsePositiveRate: number;
  falseNegativeRate: number;
  exactVerdictMatchRate: number;
  riskRangeMatchRate: number;
  evidenceConsistencyRate: number;
  averageResponseTimeMs: number;
  confusionMatrix: ConfusionMatrixCounts;
  verdictMatrix: Record<RiskVerdict, Record<RiskVerdict, number>>;
}

export interface EvaluationReport {
  generatedAt: string;
  datasetVersion: string;
  datasetScopeNote: string;
  evaluationMode: EvaluationMode;
  modelConfiguration: string;
  metrics: EvaluationMetrics;
  evidenceMismatches: Array<{
    id: string;
    title: string;
    reasons: string[];
  }>;
  identifiedWeaknesses: string[];
  improvementSuggestions: string[];
  results: CaseEvaluationResult[];
}

function roundMetric(val: number): number {
  return Math.round(val * 1000) / 1000;
}

export function isThreatVerdict(verdict: RiskVerdict): boolean {
  return verdict === "High Risk" || verdict === "Suspicious";
}

function emptyVerdictMatrix(): Record<RiskVerdict, Record<RiskVerdict, number>> {
  const tiers: RiskVerdict[] = ["Safe", "Low Risk", "Suspicious", "High Risk"];
  const matrix = {} as Record<RiskVerdict, Record<RiskVerdict, number>>;
  for (const exp of tiers) {
    matrix[exp] = { Safe: 0, "Low Risk": 0, Suspicious: 0, "High Risk": 0 };
  }
  return matrix;
}

/**
 * Checks whether an analysis output's verdicts, scores, and evidence citations are
 * mutually consistent and grounded in the actual submission text/forensics.
 */
export function auditAnalysisEvidenceConsistency(
  testCase: BenchmarkTestCase,
  analysis: ScamAnalysis,
  rawAiPayload?: unknown
): { consistent: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const derivedVerdict = deriveVerdictFromScore(analysis.riskScore);
  if (analysis.verdict !== derivedVerdict) {
    reasons.push(
      `Verdict '${analysis.verdict}' disagrees with score-derived '${derivedVerdict}' (${analysis.riskScore}/100).`
    );
  }

  const corpus = [
    testCase.senderInfo ?? "",
    testCase.subject ?? "",
    testCase.content,
    testCase.emailMeta?.rawHeaders ?? "",
  ]
    .join("\n")
    .toLowerCase();

  // Inspect ungrounded claims emitted directly by raw AI response before sanitization
  if (rawAiPayload && typeof rawAiPayload === "object") {
    const rawObj = rawAiPayload as Record<string, unknown>;
    if (
      typeof rawObj.verdict === "string" &&
      typeof rawObj.riskScore === "number" &&
      Number.isFinite(rawObj.riskScore) &&
      rawObj.verdict !== deriveVerdictFromScore(rawObj.riskScore)
    ) {
      reasons.push(
        `Raw AI verdict '${rawObj.verdict}' did not match raw score ${rawObj.riskScore}/100 before calibration.`
      );
    }
    const rawFlags = Array.isArray(rawObj.redFlags) ? rawObj.redFlags : [];
    for (const item of rawFlags) {
      if (item && typeof item === "object") {
        const excerpt = String((item as Record<string, unknown>).excerpt ?? "").trim();
        if (excerpt && !corpus.includes(excerpt.toLowerCase())) {
          reasons.push(
            `AI cited ungrounded excerpt "${excerpt}" absent from submitted evidence.`
          );
        }
      }
    }
  }

  for (const flag of analysis.redFlags) {
    const ex = flag.excerpt.trim().toLowerCase();
    if (ex && !corpus.includes(ex)) {
      reasons.push(`Red flag excerpt "${flag.excerpt}" not found verbatim in input.`);
    }
  }

  for (const tac of analysis.psychologicalTactics ?? []) {
    const ev = tac.evidence.trim().toLowerCase();
    if (ev && !corpus.includes(ev)) {
      reasons.push(
        `Psychological tactic evidence "${tac.evidence}" not found verbatim in input.`
      );
    }
  }

  if (
    analysis.verdict === "High Risk" &&
    analysis.safeReplyDraft.trim().length > 0
  ) {
    reasons.push("High Risk verdict still contains a non-empty safeReplyDraft.");
  }

  return { consistent: reasons.length === 0, reasons };
}

/**
 * Synthesizes an unassisted baseline raw JSON payload solely from the deterministic
 * pre-checks already computed by VerityCheck (URL forensics, Email Forensics,
 * Sender inspection) so deterministic evaluation measures real pipeline capability
 * without touching expected labels or fabricating scores.
 */
function buildDeterministicBaselinePayload(params: {
  urlFlagCount: number;
  maxUrlRisk: number;
  senderFlags: string[];
  emailAuthFailures: number;
  emailDomainIssues: number;
  hasPassAuth: boolean;
  regionalTermsCount: number;
  hasUrl: boolean;
  content: string;
}) {
  const redFlags: Array<{
    title: string;
    category: string;
    severity: "High" | "Medium" | "Low";
    tactic: string;
    excerpt: string;
    explanation: string;
  }> = [];

  for (const sf of params.senderFlags) {
    redFlags.push({
      title: "Sender structural anomaly",
      category: "Sender & Domain",
      severity: "High",
      tactic: "Authority Impersonation",
      excerpt: "",
      explanation: sf,
    });
  }

  // Deterministic structural baseline scoring (intentionally reflects absence of LLM semantics)
  let rawScore = params.maxUrlRisk;
  if (params.senderFlags.length > 0) {
    rawScore = Math.max(rawScore, 55 + params.senderFlags.length * 15);
  }
  if (params.emailAuthFailures > 0 || params.emailDomainIssues > 0) {
    rawScore = Math.max(
      rawScore,
      45 + params.emailAuthFailures * 20 + params.emailDomainIssues * 15
    );
  }
  if (params.regionalTermsCount >= 2 && params.urlFlagCount > 0) {
    rawScore = Math.max(rawScore, 75);
  }
  if (rawScore === 0 && params.urlFlagCount === 0 && params.senderFlags.length === 0) {
    rawScore = params.hasPassAuth || params.hasUrl ? 10 : 25;
  }

  const safetySignals: string[] = [];
  if (params.hasPassAuth) {
    safetySignals.push("SPF/DKIM/DMARC authentication headers report Pass.");
  }
  if (params.urlFlagCount === 0 && params.senderFlags.length === 0 && params.hasUrl) {
    safetySignals.push("URL uses HTTPS with no structural spoofing indicators.");
  }
  if (params.content.toLowerCase().includes("never share this code")) {
    safetySignals.push("Instructs recipient never to share verification codes.");
  }

  return {
    verdict: deriveVerdictFromScore(rawScore),
    riskScore: Math.min(100, rawScore),
    confidence:
      params.urlFlagCount > 0 || params.emailAuthFailures > 0 || params.hasPassAuth
        ? "High"
        : "Low",
    evidenceStrength:
      params.urlFlagCount + params.senderFlags.length + params.emailAuthFailures >= 2
        ? "Strong"
        : params.urlFlagCount + params.senderFlags.length > 0
          ? "Moderate"
          : "Weak",
    scamCategory:
      rawScore >= 40 ? "Deterministic Technical Signal" : "No Technical Flags",
    impersonatedEntity: "None detected",
    summary:
      "Baseline assessment derived strictly from deterministic URL, sender, email header, and script pre-checks without semantic LLM inference.",
    redFlags,
    psychologicalTactics: [],
    riskBreakdown: [],
    safetySignals,
    actionSteps: [],
    verificationChecklist: [],
    safeReplyDraft: "",
  };
}

export async function runBenchmarkEvaluation(options: {
  dataset?: BenchmarkTestCase[];
  mode?: EvaluationMode;
  aiClient?: AiClientLike;
  modelName?: string;
} = {}): Promise<EvaluationReport> {
  const dataset = options.dataset ?? BENCHMARK_DATASET;
  const mode: EvaluationMode =
    options.mode ?? (options.aiClient ? "live" : "deterministic");
  const modelName =
    options.modelName ??
    (mode === "live"
      ? process.env.GEMINI_MODEL || "gemini-3.5-flash-lite"
      : "VerityCheck Deterministic Pre-Check + Calibration Engine (offline baseline)");

  const results: CaseEvaluationResult[] = [];
  const verdictMatrix = emptyVerdictMatrix();
  const confusionMatrix: ConfusionMatrixCounts = {
    truePositive: 0,
    falsePositive: 0,
    trueNegative: 0,
    falseNegative: 0,
  };

  for (const testCase of dataset) {
    const start = performance.now();

    let effectiveSender = testCase.senderInfo ?? "";
    let effectiveSubject = testCase.subject ?? "";
    let effectiveContent = testCase.content;
    let emailForensics = undefined;

    if (testCase.channel === "email" || testCase.emailMeta) {
      const emailRes = analyzeEmailForensics({
        senderInfo: effectiveSender,
        subject: effectiveSubject,
        content: effectiveContent,
        emailMeta: testCase.emailMeta,
      });
      emailForensics = emailRes.report;
      effectiveSender = emailRes.effectiveSenderInfo;
      effectiveSubject = emailRes.effectiveSubject;
      effectiveContent = emailRes.effectiveBody;
    }

    const urlInspections = extractUrls(
      `${effectiveSubject}\n${effectiveSender}\n${effectiveContent}`,
      testCase.channel === "url" ? effectiveContent : undefined
    );
    const senderInspection = inspectSenderInfo(effectiveSender, effectiveSubject);
    const languageInfo = detectSubmissionLanguage(
      `${effectiveSubject}\n${effectiveContent}`,
      "auto"
    );

    const promptText = buildAnalysisPrompt({
      channel: testCase.channel,
      content: effectiveContent,
      senderInfo: effectiveSender,
      subject: effectiveSubject,
      hasImage: false,
      urlInspections,
      senderInspection,
      emailForensics,
      languageInfo,
      explanationLanguage: "en",
    });

    let rawAiPayload: unknown;
    if (mode === "live" && options.aiClient) {
      const resp = await options.aiClient.models.generateContent({
        model: modelName,
        contents: { parts: [{ text: promptText }] },
        config: {
          systemInstruction: SYSTEM_INSTRUCTION,
          responseMimeType: "application/json",
          responseSchema: analysisResponseSchema,
          temperature: 0.15,
        },
      });
      rawAiPayload = JSON.parse((resp.text ?? "{}").trim());
    } else {
      const urlFlagCount = urlInspections.reduce((s, u) => s + u.flags.length, 0);
      const maxUrlRisk = urlInspections.reduce(
        (m, u) => Math.max(m, u.riskScore ?? 0),
        0
      );
      const emailAuthFailures =
        emailForensics?.authentication.results.filter((r) => r.status === "Fail")
          .length ?? 0;
      const emailDomainIssues =
        emailForensics?.senderIdentity.domainIssues.length ?? 0;
      const hasPassAuth = Boolean(
        emailForensics?.authentication.results.every((r) => r.status === "Pass")
      );

      rawAiPayload = buildDeterministicBaselinePayload({
        urlFlagCount,
        maxUrlRisk,
        senderFlags: senderInspection.flags,
        emailAuthFailures,
        emailDomainIssues,
        hasPassAuth,
        regionalTermsCount: languageInfo.regionalScamTermsFound.length,
        hasUrl: urlInspections.length > 0,
        content: effectiveContent,
      });
    }

    const validated = validateAndCalibrateAnalysis(rawAiPayload, {
      content: effectiveContent,
      senderInfo: effectiveSender,
      subject: effectiveSubject,
      hasScreenshot: false,
      urlInspections,
      senderInspection,
      emailForensics,
      languageInfo,
      explanationLanguage: "en",
    });

    const elapsedMs = performance.now() - start;
    const predictedThreat = isThreatVerdict(validated.verdict);
    const binaryMatch = predictedThreat === testCase.expectedThreat;

    if (testCase.expectedThreat && predictedThreat) confusionMatrix.truePositive++;
    else if (!testCase.expectedThreat && predictedThreat)
      confusionMatrix.falsePositive++;
    else if (!testCase.expectedThreat && !predictedThreat)
      confusionMatrix.trueNegative++;
    else confusionMatrix.falseNegative++;

    verdictMatrix[testCase.expectedVerdict][validated.verdict] += 1;

    // Check raw payload consistency before post-calibration too if live, plus validated output
    const consistency = auditAnalysisEvidenceConsistency(
      testCase,
      validated,
      rawAiPayload
    );

    results.push({
      id: testCase.id,
      title: testCase.title,
      benchmarkCategory: testCase.benchmarkCategory,
      channel: testCase.channel,
      expectedVerdict: testCase.expectedVerdict,
      expectedThreat: testCase.expectedThreat,
      expectedRiskRange: testCase.expectedRiskRange,
      actualVerdict: validated.verdict,
      actualRiskScore: validated.riskScore,
      actualConfidence: validated.confidence ?? "Medium",
      predictedThreat,
      exactVerdictMatch: validated.verdict === testCase.expectedVerdict,
      withinRiskRange:
        validated.riskScore >= testCase.expectedRiskRange.min &&
        validated.riskScore <= testCase.expectedRiskRange.max,
      binaryMatch,
      evidenceConsistent: consistency.consistent,
      evidenceMismatchReasons: consistency.reasons,
      responseTimeMs: Math.round(elapsedMs * 100) / 100,
      summary: validated.summary,
    });
  }

  const totalCases = results.length || 1;
  const { truePositive, falsePositive, trueNegative, falseNegative } =
    confusionMatrix;

  const accuracy = (truePositive + trueNegative) / totalCases;
  const precision =
    truePositive + falsePositive > 0
      ? truePositive / (truePositive + falsePositive)
      : 0;
  const recall =
    truePositive + falseNegative > 0
      ? truePositive / (truePositive + falseNegative)
      : 0;
  const f1Score =
    precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const falsePositiveRate =
    falsePositive + trueNegative > 0
      ? falsePositive / (falsePositive + trueNegative)
      : 0;
  const falseNegativeRate =
    falseNegative + truePositive > 0
      ? falseNegative / (falseNegative + truePositive)
      : 0;

  const exactVerdictMatchRate =
    results.filter((r) => r.exactVerdictMatch).length / totalCases;
  const riskRangeMatchRate =
    results.filter((r) => r.withinRiskRange).length / totalCases;
  const evidenceConsistencyRate =
    results.filter((r) => r.evidenceConsistent).length / totalCases;
  const averageResponseTimeMs =
    results.reduce((sum, r) => sum + r.responseTimeMs, 0) / totalCases;

  const evidenceMismatches = results
    .filter((r) => !r.evidenceConsistent)
    .map((r) => ({
      id: r.id,
      title: r.title,
      reasons: r.evidenceMismatchReasons,
    }));

  const identifiedWeaknesses: string[] = [];
  const fnCases = results.filter((r) => r.expectedThreat && !r.predictedThreat);
  const fpCases = results.filter((r) => !r.expectedThreat && r.predictedThreat);

  if (fnCases.length > 0) {
    identifiedWeaknesses.push(
      `${fnCases.length} threat sample(s) missed binary threat detection (${fnCases.map((c) => `${c.id}: ${c.title}`).join("; ")}).`
    );
  }
  if (fpCases.length > 0) {
    identifiedWeaknesses.push(
      `${fpCases.length} benign/ambiguous sample(s) were over-flagged (${fpCases.map((c) => `${c.id}: ${c.title}`).join("; ")}).`
    );
  }
  if (mode === "deterministic") {
    identifiedWeaknesses.push(
      "Offline deterministic mode evaluates URL/sender/header/script signals without Gemini LLM semantic reasoning, so pure social-engineering scams without suspicious domains (e.g. BEC/crypto texts without malicious links) score lower unless live Gemini inference is enabled."
    );
  }
  const lowConfidenceLegit = results.filter(
    (r) => !r.expectedThreat && r.actualRiskScore === 0 && r.actualConfidence === "Low"
  );
  if (lowConfidenceLegit.length > 0) {
    identifiedWeaknesses.push(
      `${lowConfidenceLegit.length} benign message(s) lacking email authentication headers carried Low confidence due to sparse context.`
    );
  }

  const improvementSuggestions = [
    "Enable live Gemini inference with GEMINI_API_KEY when evaluating pure social-engineering messages lacking suspicious links (e.g., gift-card BEC and off-platform crypto pitches).",
    "Add lightweight deterministic lexical cues for gift-card/advance-fee phrases in the offline fallback layer so offline resilience improves when AI quota or network fails.",
    "Expand the curated benchmark over time with screenshot and multi-turn conversational lures while keeping synthetic test boundaries intact.",
  ];

  return {
    generatedAt: new Date().toISOString(),
    datasetVersion: BENCHMARK_DATASET_VERSION,
    datasetScopeNote:
      "Internal synthetic 20-case curated test benchmark (not a real-world population prevalence study). All metrics reflect observed outputs from executing this suite directly.",
    evaluationMode: mode,
    modelConfiguration: modelName,
    metrics: {
      totalCases: results.length,
      accuracy: roundMetric(accuracy),
      precision: roundMetric(precision),
      recall: roundMetric(recall),
      f1Score: roundMetric(f1Score),
      falsePositiveRate: roundMetric(falsePositiveRate),
      falseNegativeRate: roundMetric(falseNegativeRate),
      exactVerdictMatchRate: roundMetric(exactVerdictMatchRate),
      riskRangeMatchRate: roundMetric(riskRangeMatchRate),
      evidenceConsistencyRate: roundMetric(evidenceConsistencyRate),
      averageResponseTimeMs: Math.round(averageResponseTimeMs * 100) / 100,
      confusionMatrix,
      verdictMatrix,
    },
    evidenceMismatches,
    identifiedWeaknesses,
    improvementSuggestions,
    results,
  };
}

export function buildEvaluationCsv(report: EvaluationReport): string {
  const esc = (v: string | number | boolean) => {
    const s = String(v);
    const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
    return /[",\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };

  const lines = [
    "VerityCheck Benchmark Evaluation Report",
    `Generated At,${esc(report.generatedAt)}`,
    `Dataset Version,${esc(report.datasetVersion)}`,
    `Evaluation Mode,${esc(report.evaluationMode)}`,
    `Model Configuration,${esc(report.modelConfiguration)}`,
    `Accuracy,${report.metrics.accuracy}`,
    `Precision,${report.metrics.precision}`,
    `Recall,${report.metrics.recall}`,
    `F1 Score,${report.metrics.f1Score}`,
    `False Positive Rate,${report.metrics.falsePositiveRate}`,
    `False Negative Rate,${report.metrics.falseNegativeRate}`,
    "",
    "ID,Title,Category,Channel,Expected Verdict,Actual Verdict,Expected Risk Min,Expected Risk Max,Actual Risk Score,Confidence,Binary Match,Exact Verdict Match,Within Range,Evidence Consistent,Response Time (ms)",
  ];

  for (const r of report.results) {
    lines.push(
      [
        esc(r.id),
        esc(r.title),
        esc(r.benchmarkCategory),
        esc(r.channel),
        esc(r.expectedVerdict),
        esc(r.actualVerdict),
        r.expectedRiskRange.min,
        r.expectedRiskRange.max,
        r.actualRiskScore,
        esc(r.actualConfidence),
        r.binaryMatch,
        r.exactVerdictMatch,
        r.withinRiskRange,
        r.evidenceConsistent,
        r.responseTimeMs,
      ].join(",")
    );
  }

  return lines.join("\n");
}
