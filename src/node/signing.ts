/** HMAC signatures for shareable reports. Node-only. */
import { createHmac, timingSafeEqual } from "node:crypto";
import type { AnalysisReport } from "../core/analyze-buffer.js";

export interface SignedReport {
  version: 1;
  signedAt: string;
  algorithm: "HMAC-SHA-256";
  signature: string;
  report: AnalysisReport;
}

export function signReport(report: AnalysisReport, secret: string, signedAt = new Date().toISOString()): SignedReport {
  if (!secret) throw new Error("Signing key must not be empty");
  const payload = JSON.stringify(report);
  const signature = createHmac("sha256", secret).update(payload).digest("hex");
  return { version: 1, signedAt, algorithm: "HMAC-SHA-256", signature, report };
}

export function verifyReport(signed: SignedReport, secret: string): { valid: boolean; reason?: string } {
  if (signed.version !== 1 || signed.algorithm !== "HMAC-SHA-256") {
    return { valid: false, reason: "Unsupported signed report format" };
  }
  if (!secret) return { valid: false, reason: "Signing key must not be empty" };
  const expected = createHmac("sha256", secret).update(JSON.stringify(signed.report)).digest("hex");
  const actual = signed.signature;
  if (actual.length !== expected.length || !timingSafeEqual(Buffer.from(actual, "hex"), Buffer.from(expected, "hex"))) {
    return { valid: false, reason: "Signature mismatch" };
  }
  return { valid: true };
}
