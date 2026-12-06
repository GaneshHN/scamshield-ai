/**
 * CLI Benchmark Runner for VerityCheck / ScamShield AI.
 * Executes the curated 20-case synthetic dataset through the VerityCheck evaluation
 * pipeline, prints observed metrics, and writes reproducible JSON + CSV artifacts
 * to evaluation/latest-report.json and evaluation/latest-report.csv.
 *
 * Usage:
 *   npm run eval                # Offline deterministic baseline pipeline
 *   npm run eval -- --live      # Live Gemini evaluation (requires GEMINI_API_KEY)
 */
import "dotenv/config";
import fs from "node:fs";
import path from "node:path";
import { GoogleGenAI } from "@google/genai";
import type { AiClientLike } from "../server.ts";
import {
  buildEvaluationCsv,
  runBenchmarkEvaluation,
} from "../server/evaluationRunner.ts";

async function main() {
  const args = process.argv.slice(2);
  const wantLive = args.includes("--live");

  let aiClient: AiClientLike | undefined;
  let mode: "deterministic" | "live" = "deterministic";

  if (wantLive) {
    if (!process.env.GEMINI_API_KEY) {
      console.error(
        "ERROR: --live evaluation requested, but GEMINI_API_KEY is not set in environment."
      );
      process.exit(1);
    }
    aiClient = new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY,
    }) as unknown as AiClientLike;
    mode = "live";
  }

  const report = await runBenchmarkEvaluation({ mode, aiClient });

  const outDir = path.resolve(process.cwd(), "evaluation");
  fs.mkdirSync(outDir, { recursive: true });
  const jsonPath = path.join(outDir, "latest-report.json");
  const csvPath = path.join(outDir, "latest-report.csv");

  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2), "utf-8");
  fs.writeFileSync(csvPath, buildEvaluationCsv(report), "utf-8");

  const { metrics } = report;
  console.log("=== VerityCheck Benchmark Evaluation ===");
  console.log(`Generated At:        ${report.generatedAt}`);
  console.log(`Dataset Version:     ${report.datasetVersion} (${metrics.totalCases} cases)`);
  console.log(`Mode / Model:        ${report.evaluationMode} | ${report.modelConfiguration}`);
  console.log(`Scope Note:          ${report.datasetScopeNote}`);
  console.log("----------------------------------------");
  console.log(`Binary Accuracy:     ${(metrics.accuracy * 100).toFixed(1)}%`);
  console.log(`Precision:           ${(metrics.precision * 100).toFixed(1)}%`);
  console.log(`Recall:              ${(metrics.recall * 100).toFixed(1)}%`);
  console.log(`F1 Score:            ${(metrics.f1Score * 100).toFixed(1)}%`);
  console.log(`False Positive Rate: ${(metrics.falsePositiveRate * 100).toFixed(1)}%`);
  console.log(`False Negative Rate: ${(metrics.falseNegativeRate * 100).toFixed(1)}%`);
  console.log(`Exact Verdict Match: ${(metrics.exactVerdictMatchRate * 100).toFixed(1)}%`);
  console.log(`Risk Range Match:    ${(metrics.riskRangeMatchRate * 100).toFixed(1)}%`);
  console.log(`Evidence Consistent: ${(metrics.evidenceConsistencyRate * 100).toFixed(1)}%`);
  console.log(`Avg Response Time:   ${metrics.averageResponseTimeMs} ms`);
  console.log(
    `Confusion Matrix:    TP=${metrics.confusionMatrix.truePositive}, FP=${metrics.confusionMatrix.falsePositive}, TN=${metrics.confusionMatrix.trueNegative}, FN=${metrics.confusionMatrix.falseNegative}`
  );
  console.log(`Saved JSON: ${jsonPath}`);
  console.log(`Saved CSV:  ${csvPath}`);
}

main().catch((err) => {
  console.error("Evaluation failed:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
