import { describe, it, expect } from "vitest";
import { reportToMarkdown } from "../src/core/report.js";
import { analyzeBuffer } from "../src/core/analyze-buffer.js";
import { makeElf64, makeZip } from "./helpers.js";
import { makePe } from "./fixtures/makePe.js";
import { makeMacho64 } from "./fixtures/makeMacho64.js";

const encoder = new TextEncoder();

describe("reportToMarkdown", () => {
  it("renders the ELF section with build metadata", () => {
    const md = reportToMarkdown(analyzeBuffer(makeElf64({ buildId: "0123456789abcdef0123456789abcdef01234567" }), "sample.elf"));
    expect(md).toContain("## ELF layout");
    expect(md).toContain("GNU build-id");
    expect(md).toContain("## Hardening");
    expect(md).toContain("**PIE**");
  });

  it("renders the PE section with imphash, PDB, version info and delay imports", () => {
    const md = reportToMarkdown(analyzeBuffer(makePe(), "sample.exe"));
    expect(md).toContain("## PE layout");
    expect(md).toContain("ImpHash");
    expect(md).toContain("PDB path");
    expect(md).toContain("Version info");
    expect(md).toContain("Delay imports");
    expect(md).toContain("Authenticode SHA-256");
    expect(md).toContain("Overlay");
  });

  it("renders the Mach-O section with UUID and dylibs", () => {
    const md = reportToMarkdown(analyzeBuffer(makeMacho64(), "sample.macho"));
    expect(md).toContain("## Mach-O layout");
    expect(md).toContain("UUID");
    expect(md).toContain("Dylibs");
  });

  it("renders the archive section with suspicious entries", () => {
    const zip = makeZip([
      { name: "payload.exe", content: "MZ" },
      { name: "readme.txt", content: "hello" },
    ]);
    const md = reportToMarkdown(analyzeBuffer(zip, "bundle.zip"));
    expect(md).toContain("## Archive (zip)");
    expect(md).toContain("Suspicious entries");
    expect(md).toContain("payload.exe");
  });

  it("renders the JavaScript section", () => {
    const source = encoder.encode(
      "eval(atob('eA==')); const u = 'https://api.example.com/v1'; fetch('/api/users/1'); //# sourceMappingURL=app.js.map\n",
    );
    const md = reportToMarkdown(analyzeBuffer(source, "app.js"));
    expect(md).toContain("## JavaScript bundle");
    expect(md).toContain("Source map:** app.js.map");
    expect(md).toContain("Obfuscation score");
    expect(md).toContain("Suspicious calls");
  });

  it("renders high entropy regions and packer signals", () => {
    const noise = new Uint8Array(16384);
    for (let i = 0; i < noise.length; i++) noise[i] = (i * 2654435761) >>> 24 & 0xff;
    noise.set(new TextEncoder().encode("UPX!"), 0);
    const md = reportToMarkdown(analyzeBuffer(noise, "packed.bin"));
    expect(md).toContain("High entropy regions");
    expect(md).toContain("Packer signals");
  });
});
