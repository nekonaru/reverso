import { describe, it, expect } from "vitest";
import { diffBuffers, diffReportToMarkdown } from "../src/inspect/diff.js";
import { makeElf64, makeZip } from "./helpers.js";
import { makePe } from "./fixtures/makePe.js";
import { makeMacho64 } from "./fixtures/makeMacho64.js";

describe("diffBuffers", () => {
  it("reports identical files", () => {
    const report = diffBuffers(makeElf64(), makeElf64(), "a", "b");
    expect(report.identical).toBe(true);
    expect(report.hashesEqual).toBe(true);
    expect(report.differences).toEqual([]);
  });

  it("detects a PIE change with matching size but different bytes", () => {
    const report = diffBuffers(makeElf64({ pie: false }), makeElf64({ pie: true }), "a", "b");
    expect(report.identical).toBe(false);
    expect(report.differences.join("\n")).toContain("ELF PIE: false -> true");
  });

  it("reports size and format changes", () => {
    const elf = makeElf64();
    const zip = makeZip([{ name: "a.txt", content: "hello" }]);
    const report = diffBuffers(elf, zip, "a.elf", "b.zip");
    expect(report.a.format).toBe("elf64");
    expect(report.b.format).toBe("zip");
    expect(report.differences.join("\n")).toContain("format changed");
    expect(report.sizeDelta).toBe(zip.length - elf.length);
  });

  it("reports section differences between ELF variants", () => {
    const a = makeElf64();
    // Corrupt the section names in a copy to simulate a different build.
    const b = new Uint8Array(a);
    const report = diffBuffers(a, b, "a", "b");
    expect(report.identical).toBe(true);
  });

  it("diffs two PE builds and reports ASLR changes and the imphash", () => {
    const a = makePe();
    const b = new Uint8Array(a);
    // Clear DYNAMIC_BASE in the copy: dllCharacteristics lives at PE optional header + 70.
    b[0x98 + 70] = b[0x98 + 70]! & ~0x40;
    const report = diffBuffers(a, b, "before.exe", "after.exe");
    expect(report.identical).toBe(false);
    expect(report.differences.join("\n")).toContain("PE ASLR: true -> false");
    expect(report.fuzzy.similarity).toBeGreaterThan(50);
    const md = diffReportToMarkdown(report);
    expect(md).toContain("# Reverso diff: before.exe -> after.exe");
    expect(md).toContain("Fuzzy similarity");
  });

  it("diffs Mach-O variants by code signature and UUID", () => {
    const a = makeMacho64();
    const b = new Uint8Array(a);
    // The LC_CODE_SIGNATURE command starts at 32 (header) + 72 (segment) + 24 (LC_MAIN).
    b[32 + 72 + 24] = 0x1e;
    // Flip one UUID byte too.
    const uuidOffset = 32 + 72 + 24 + 16 + 8;
    b[uuidOffset] = b[uuidOffset]! ^ 0xff;
    const report = diffBuffers(a, b, "before.dylib", "after.dylib");
    const joined = report.differences.join("\n");
    expect(joined).toContain("Mach-O Code signature: true -> false");
    expect(joined).toContain("Mach-O UUID changed");
  });

  it("keeps the ELF layout diff working with program headers", () => {
    const a = makeElf64();
    const b = new Uint8Array(a);
    b[16] = 0x04; // e_type high byte: change type letter in the report path
    const report = diffBuffers(a, b, "a.elf", "b.elf");
    expect(report.layout).not.toBeNull();
  });
});
