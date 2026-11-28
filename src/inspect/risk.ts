/** Explainable 0-100 risk score derived from static findings. */
import type { AnalysisReport } from "../core/analyze-buffer.js";

export interface RiskAssessment {
  score: number;
  reasons: string[];
}

export type RiskWeights = Partial<Record<"hardening" | "packer" | "secret" | "entropy" | "obfuscation" | "memory", number>>;

export function assessRisk(report: AnalysisReport, weights: RiskWeights = {}): RiskAssessment {
  let score = 0;
  const reasons: string[] = [];
  const add = (points: number, reason: string, category?: keyof RiskWeights, cap?: number): void => {
    const multiplier = category ? weights[category] ?? 1 : 1;
    const before = score;
    score = Math.min(100, score + Math.max(0, Math.round(points * multiplier)));
    if (score > before) reasons.push(`${reason} (+${score - before}${cap ? `, capped at ${cap}` : ""})`);
  };

  const failed = (report.hardening?.checks ?? []).filter((check) => check.status === "fail");
  if (failed.length > 0) add(Math.min(30, failed.length * 8), `${failed.length} hardening check(s) failed`, "hardening", 30);
  if (report.packerSignals.length > 0) add(Math.min(25, report.packerSignals.length * 10), "packer signals present", "packer", 25);
  const secretTypes = new Set((report.javascript?.secrets ?? []).map((secret) => secret.type));
  if (secretTypes.size > 0) add(Math.min(25, secretTypes.size * 12), `${secretTypes.size} secret type(s) in JavaScript`, "secret", 25);
  if (report.entropy >= 7.5) add(10, "very high file entropy", "entropy");
  if (report.javascript && report.javascript.obfuscation.score >= 50) add(10, "JavaScript obfuscation score above 50", "obfuscation");
  if (failed.some((check) => check.name.includes("NX") || check.name.includes("ASLR"))) add(10, "memory protection missing", "memory");

  return { score, reasons };
}
