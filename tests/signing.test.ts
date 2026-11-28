import { describe, it, expect } from "vitest";
import { analyzeBuffer } from "../src/core/analyze-buffer.js";
import { signReport, verifyReport } from "../src/node/signing.js";

describe("report signing", () => {
  it("verifies an unmodified report and rejects tampering", () => {
    const report = analyzeBuffer(new TextEncoder().encode("sample"), "sample.bin");
    const signed = signReport(report, "test-secret");
    expect(signed.algorithm).toBe("HMAC-SHA-256");
    expect(verifyReport(signed, "test-secret").valid).toBe(true);
    const tampered = { ...signed, report: { ...report, sizeBytes: report.sizeBytes + 1 } };
    expect(verifyReport(tampered, "test-secret").reason).toBe("Signature mismatch");
    expect(verifyReport(signed, "wrong-secret").valid).toBe(false);
  });
});
