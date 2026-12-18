import { describe, it, expect } from "vitest";
import { parseMachO } from "../src/binary/macho.js";
import { hardeningReport } from "../src/binary/hardening.js";
import { makeMacho64 } from "./fixtures/makeMacho64.js";



describe("parseMachO", () => {
  it("parses header, segments, encryption and signature markers", () => {
    const macho = parseMachO(makeMacho64());
    expect(macho.bitness).toBe(64);
    expect(macho.cpuName).toBe("arm64");
    expect(macho.fileTypeName).toBe("execute");
    expect(macho.segments).toHaveLength(1);
    expect(macho.segments[0]!.name).toBe("__TEXT");
    expect(macho.hasEntryPoint).toBe(true);
    expect(macho.hasCodeSignature).toBe(true);
    expect(macho.encrypted).toBe(false);
    expect(macho.flags).toContain("pie");
    expect(macho.uuid).toBe("00112233-4455-6677-8899-aabbccddeeff");
    expect(macho.dylibs).toEqual(["@rpath/libfoo.dylib"]);
    expect(macho.rpaths).toEqual([]);
  });

  it("parses fat universal binaries and every slice", () => {
    const slice = makeMacho64();
    const headerLength = 8 + 20 * 2;
    const buf = Buffer.alloc(headerLength + slice.length * 2);
    buf.writeUInt32BE(0xcafebabe, 0);
    buf.writeUInt32BE(2, 4); // nfat_arch
    const cpus = [7, 16777228];
    let offset = headerLength;
    for (let i = 0; i < 2; i++) {
      const entry = 8 + i * 20;
      buf.writeUInt32BE(cpus[i]!, entry);
      buf.writeUInt32BE(3, entry + 4); // cpusubtype
      buf.writeUInt32BE(offset, entry + 8);
      buf.writeUInt32BE(slice.length, entry + 12);
      buf.writeUInt32BE(12, entry + 16); // align
      Buffer.from(slice).copy(buf, offset);
      offset += slice.length;
    }
    const macho = parseMachO(new Uint8Array(buf));
    expect(macho.isFat).toBe(true);
    expect(macho.fatArchitectures).toEqual(cpus);
    expect(macho.fatSlices).toHaveLength(2);
    expect(macho.fatSlices[0]).toMatchObject({
      cpuType: 7,
      bitness: 64,
      fileType: "execute",
      segments: ["__TEXT"],
      uuid: "00112233-4455-6677-8899-aabbccddeeff",
      error: null,
    });
  });
});

describe("hardeningReport (Mach-O)", () => {
  it("reports signature and PIE as info/pass", () => {
    const report = hardeningReport(makeMacho64(), "macho64");
    const byName = new Map(report.checks.map((c) => [c.name, c.status]));
    expect(byName.get("Code signature")).toBe("pass");
    expect(byName.get("Encryption (FairPlay)")).toBe("info");
  });
});
