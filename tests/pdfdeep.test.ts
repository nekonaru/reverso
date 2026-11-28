import { describe, it, expect } from "vitest";
import { deflateRawSync } from "node:zlib";
import { parsePdfDeep } from "../src/node/pdfdeep.js";

describe("PDF deep streams", () => {
  it("decodes FlateDecode streams", () => {
    const stream = deflateRawSync(Buffer.from("BT /F1 12 Tf (Hello embedded text) Tj ET", "latin1"));
    const pdf = Buffer.concat([
      Buffer.from("%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode /Length 100 >>\nstream\n", "latin1"),
      stream,
      Buffer.from("\nendstream\nendobj\n", "latin1"),
    ]);
    const info = parsePdfDeep(new Uint8Array(pdf));
    expect(info.streams).toBe(1);
    expect(info.decoded).toBe(1);
    expect(info.strings.some((s) => s.includes("Hello embedded text"))).toBe(true);
  });
});
