import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { parsePe } from "../src/binary/pe.js";
import { hardeningReport } from "../src/binary/hardening.js";
import { makePe } from "./fixtures/makePe.js";



describe("parsePe", () => {
  it("parses sections, imports, exports and characteristics", () => {
    const buf = makePe();
    const pe = parsePe(buf);
    expect(pe.machineName).toBe("x86");
    expect(pe.bitness).toBe(32);
    expect(pe.isDotNet).toBe(false);
    expect(pe.sections.map((s) => s.name)).toEqual([".text", ".idata"]);
    expect(pe.imports).toHaveLength(1);
    expect(pe.imports[0]!.dll).toBe("kernel32.dll");
    expect(pe.imports[0]!.functions).toContain("CreateFileA");
    expect(pe.delayImports).toHaveLength(1);
    expect(pe.delayImports[0]!.dll).toBe("user32.dll");
    expect(pe.delayImports[0]!.functions).toContain("MessageBoxA");
    expect(pe.pdbPath).toBe("C:\\build\\reverso.pdb");
    expect(pe.debugDirectories).toBe(1);
    expect(pe.versionInfo).toEqual({ fileVersion: "1.2.3.4", productVersion: "5.6.7.8" });
    expect(pe.exports).toContain("ReversoExport");
    expect(pe.hasCertificate).toBe(true);
    expect(pe.imphash).toBe(createHash("md5").update("kernel32.createfilea", "utf8").digest("hex"));
    expect(pe.sections.every((s) => s.entropy >= 0 && s.entropy <= 8)).toBe(true);

    // Rich header: product 9, build 0x1234 (4660), count 5 and product 260, build 22136, count 1.
    expect(pe.rich?.compilers).toEqual([
      { productId: 9, buildNumber: 4660, count: 5 },
      { productId: 260, buildNumber: 22136, count: 1 },
    ]);
    expect(pe.rich?.richHash).toBe(createHash("md5").update("9.4660.5,260.22136.1", "utf8").digest("hex"));

    // Authenticode digest: checksum and certificate directory entry zeroed, cert table excluded.
    const csOff = 0x98 + 64;
    const certDirOff = 0x98 + 96 + 4 * 8;
    const digest = (algorithm: "sha1" | "sha256"): string => {
      const hash = createHash(algorithm);
      hash.update(buf.subarray(0, csOff));
      hash.update(Buffer.alloc(4));
      hash.update(buf.subarray(csOff + 4, certDirOff));
      hash.update(Buffer.alloc(8));
      hash.update(buf.subarray(certDirOff + 8, 0x600));
      hash.update(buf.subarray(0x700));
      return hash.digest("hex");
    };
    expect(pe.authenticode.sha256).toBe(digest("sha256"));
    expect(pe.authenticode.sha1).toBe(digest("sha1"));

    // Overlay: the 512 bytes appended after the last section's raw data.
    expect(pe.overlay?.size).toBe(512);
    expect(pe.overlay?.sha256).toBe(createHash("sha256").update(buf.subarray(0x600)).digest("hex"));
    expect(pe.aslr).toBe(true);
    expect(pe.nxCompat).toBe(true);
    expect(pe.highEntropyVa).toBe(true);
    expect(pe.cfg).toBe(true);
    expect(pe.characteristics).toContain("executable");
    expect(pe.dllCharacteristics).toContain("dynamic-base");
  });
});

describe("hardeningReport (PE)", () => {
  it("passes ASLR, NX and CFG", () => {
    const report = hardeningReport(makePe(), "pe");
    const byName = new Map(report.checks.map((c) => [c.name, c.status]));
    expect(byName.get("ASLR")).toBe("pass");
    expect(byName.get("NX compat")).toBe("pass");
    expect(byName.get("Control Flow Guard")).toBe("pass");
    expect(byName.get("Signed")).toBe("pass");
  });
});
