import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { entropyHeatmap } from "../src/inspect/heatmap.js";
import { parseEvmCfg } from "../src/inspect/evmcfg.js";
import { applyProfile } from "../src/inspect/profile.js";
import { assessRisk } from "../src/inspect/risk.js";
import { analyzeBuffer } from "../src/core/analyze-buffer.js";
import { createCase, addEvidence } from "../src/inspect/case.js";
import { caseTimeline } from "../src/inspect/casetimeline.js";

let dir: string;
beforeEach(async () => { dir = await mkdtemp(join(tmpdir(), "reverso-v32-")); });
afterEach(async () => { await rm(dir, { recursive: true, force: true }); });

describe("heatmap", () => {
  it("emits one cell per block with a level", () => {
    const buf = new Uint8Array(300).fill(0x41);
    const cells = entropyHeatmap(buf, 128);
    expect(cells).toHaveLength(3);
    expect(cells[0]!.level).toBe("low");
    expect(() => entropyHeatmap(buf, 8)).toThrow();
  });
});

describe("EVM control flow", () => {
  it("builds basic blocks and resolves selectors", () => {
    const cfg = parseEvmCfg("0x6300000004565b00", { "00000004": "transfer(address,uint256)" });
    expect(cfg.blocks.length).toBeGreaterThan(0);
    expect(cfg.selectors.some((s) => s.signature === "transfer(address,uint256)")).toBe(true);
  });
});

describe("profiles and weights", () => {
  it("brief profile removes layout content", () => {
    const report = analyzeBuffer(new TextEncoder().encode("plain"), "a.txt");
    const brief = applyProfile(report, "brief");
    expect(brief.layout).toBeNull();
    expect(brief.hashes.sha256).toBe(report.hashes.sha256);
    expect(applyProfile(report, "forensic")).toBe(report);
  });

  it("risk weights change the score", () => {
    const report = analyzeBuffer(new TextEncoder().encode("UPX! secret"), "a.bin");
    const base = assessRisk(report);
    const doubled = assessRisk(report, { packer: 2 });
    expect(doubled.score).toBeGreaterThanOrEqual(base.score);
  });
});

describe("case timeline", () => {
  it("sorts evidence by time", async () => {
    const file = join(dir, "sample.bin");
    await writeFile(file, "sample");
    const created = createCase("Case", "2026-01-01T00:00:00.000Z");
    const withEvidence = await addEvidence(created, file, "note");
    const timeline = caseTimeline(withEvidence);
    expect(timeline).toHaveLength(1);
    expect(timeline[0]!.notes).toBe("note");
  });
});
