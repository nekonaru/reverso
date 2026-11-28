import { describe, it, expect } from "vitest";
import { parseX509 } from "../src/inspect/x509.js";

function lengthBytes(length: number): Buffer {
  if (length < 128) return Buffer.from([length]);
  const bytes: number[] = [];
  let n = length;
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

const tlv = (tag: number, content: Buffer): Buffer =>
  Buffer.concat([Buffer.from([tag]), lengthBytes(content.length), content]);
const seq = (...parts: Buffer[]): Buffer => tlv(0x30, Buffer.concat(parts));
const set = (...parts: Buffer[]): Buffer => tlv(0x31, Buffer.concat(parts));
const utf8 = (value: string): Buffer => tlv(0x0c, Buffer.from(value, "utf8"));
const integer = (value: number): Buffer => tlv(0x02, Buffer.from([value]));

function oid(value: string): Buffer {
  const arcs = value.split(".").map(Number);
  const bytes: number[] = [40 * arcs[0]! + arcs[1]!];
  for (const arc of arcs.slice(2)) {
    const group: number[] = [];
    let n = arc;
    group.unshift(n & 0x7f);
    n >>= 7;
    while (n > 0) { group.unshift((n & 0x7f) | 0x80); n >>= 7; }
    bytes.push(...group);
  }
  return tlv(0x06, Buffer.from(bytes));
}

function name(value: string): Buffer {
  return seq(set(seq(oid("2.5.4.3"), utf8(value))));
}

function makeCertificate(): Uint8Array {
  const version = tlv(0xa0, integer(2));
  const validity = seq(tlv(0x17, Buffer.from("240101000000Z", "ascii")), tlv(0x17, Buffer.from("250101000000Z", "ascii")));
  const spki = seq(seq(oid("1.2.840.113549.1.1.1")), tlv(0x03, Buffer.from([0x00, 0x01])));
  const sanValue = seq(tlv(0x82, Buffer.from("example.com", "ascii")));
  const extension = seq(seq(oid("2.5.29.17"), tlv(0x04, sanValue)));
  const extensions = tlv(0xa3, seq(extension));
  const tbs = seq(version, integer(1), seq(oid("1.2.840.113549.1.1.11")), name("Test CA"), validity, name("Test Leaf"), spki, extensions);
  const cert = seq(tbs, seq(oid("1.2.840.113549.1.1.11")), tlv(0x03, Buffer.from([0x00, 0x01])));
  return new Uint8Array(cert);
}

describe("X.509 parser", () => {
  it("reads fields, SAN and a deterministic fingerprint", () => {
    const der = makeCertificate();
    const info = parseX509(der);
    expect(info.version).toBe(3);
    expect(info.serial).toBe("01");
    expect(info.issuer).toContain("CN=Test CA");
    expect(info.subject).toContain("CN=Test Leaf");
    expect(info.signatureAlgorithm).toBe("sha256WithRSAEncryption");
    expect(info.notBefore).toContain("2024-01-01");
    expect(info.san).toContain("example.com");
    expect(info.fingerprintSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(parseX509(der).fingerprintSha256).toBe(info.fingerprintSha256);
  });

  it("rejects non-certificate DER", () => {
    expect(() => parseX509(new Uint8Array([0x02, 0x01, 0x01]))).toThrow(/X.509/);
  });
});
