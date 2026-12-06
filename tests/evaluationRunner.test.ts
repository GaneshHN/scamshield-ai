/**
 * Tests for the VerityCheck Benchmark Evaluation Dataset and Runner.
 * Covers dataset schema/category completeness, confusion matrix & F1 calculations,
 * evidence-consistency mismatch detection, CSV export, and offline pipeline execution.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  BENCHMARK_DATASET,
  BENCHMARK_DATASET_VERSION,
  type BenchmarkCategory,
} from "../evaluation/benchmarkDataset.ts";
import {
  auditAnalysisEvidenceConsistency,
  buildEvaluationCsv,
  runBenchmarkEvaluation,
} from "../server/evaluationRunner.ts";
import { inspectSenderInfo, validateAndCalibrateAnalysis } from "../server/analysisEngine.ts";

test("Benchmark dataset covers all 10 required categories with unique IDs and valid ranges", () => {
  const requiredCategories: BenchmarkCategory[] = [
    "Phishing Message",
    "Fake Banking Alert",
    "Payment Scam",
    "Job Scam",
    "Investment Scam",
    "Impersonation Message",
    "Suspicious URL",
    "Legitimate Transactional",
    "Legitimate Promotional",
    "Ambiguous",
  ];

  const presentCategories = new Set(BENCHMARK_DATASET.map((c) => c.benchmarkCategory));
  for (const cat of requiredCategories) {
    assert.ok(presentCategories.has(cat), `Missing category: ${cat}`);
  }

  const ids = new Set(BENCHMARK_DATASET.map((c) => c.id));
  assert.equal(ids.size, BENCHMARK_DATASET.length);
  for (const c of BENCHMARK_DATASET) {
    assert.ok(c.content.trim().length > 0);
    assert.ok(c.rationale.trim().length > 0);
    assert.ok(c.expectedRiskRange.min <= c.expectedRiskRange.max);
  }
});

test("Offline deterministic benchmark runner executes actual pipeline and computes metrics", async () => {
  const report = await runBenchmarkEvaluation({ mode: "deterministic" });

  assert.equal(report.datasetVersion, BENCHMARK_DATASET_VERSION);
  assert.equal(report.evaluationMode, "deterministic");
  assert.match(report.datasetScopeNote, /not a real-world population/i);
  assert.equal(report.metrics.totalCases, BENCHMARK_DATASET.length);

  const cm = report.metrics.confusionMatrix;
  assert.equal(
    cm.truePositive + cm.falsePositive + cm.trueNegative + cm.falseNegative,
    BENCHMARK_DATASET.length
  );
  assert.ok(report.metrics.accuracy >= 0 && report.metrics.accuracy <= 1);
  assert.ok(report.metrics.f1Score >= 0 && report.metrics.f1Score <= 1);
  assert.ok(report.metrics.averageResponseTimeMs >= 0);
  assert.ok(report.identifiedWeaknesses.length >= 1);

  const csv = buildEvaluationCsv(report);
  assert.match(csv, /BENCH-01/);
  assert.match(csv, /F1 Score/);
});

test("Evidence consistency auditor flags AI explanations that cite ungrounded quotes or contradict risk scores", () => {
  const sample = BENCHMARK_DATASET[0];
  const fabricatedRawAi = {
    verdict: "Safe",
    riskScore: 85,
    redFlags: [
      {
        title: "Fabricated Quote",
        category: "Financial Request",
        severity: "High",
        tactic: "Artificial Urgency",
        excerpt: "Wire $9,000 in Bitcoin immediately",
        explanation: "Not actually in the message.",
      },
    ],
  };

  const calibrated = validateAndCalibrateAnalysis(fabricatedRawAi, {
    content: sample.content,
    senderInfo: sample.senderInfo ?? "",
    subject: sample.subject ?? "",
    hasScreenshot: false,
    urlInspections: [],
    senderInspection: inspectSenderInfo(sample.senderInfo ?? ""),
  });

  const audit = auditAnalysisEvidenceConsistency(sample, calibrated, fabricatedRawAi);
  assert.equal(audit.consistent, false);
  assert.ok(audit.reasons.some((r) => r.includes("did not match raw score")));
  assert.ok(audit.reasons.some((r) => r.includes("ungrounded excerpt")));
});
