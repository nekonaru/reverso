/** Minimal X.509 DER reader. Parses fields, never validates trust or signatures. */
import { createHash } from "node:crypto";

export interface X509Info {
  version: number;
  serial: string;
  issuer: string;
  subject: string;
  signatureAlgorithm: string;
  notBefore: string | null;
  notAfter: string | null;
  san: string[];
  fingerprintSha256: string;
  derBytes: number;
}

const OID_NAMES: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.17": "POSTALCODE",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
};

interface Tlv {
  tag: number;
  content: Uint8Array;
  next: number;
}

function readTlv(buf: Uint8Array, offset: number): Tlv {
  if (offset + 2 > buf.length) throw new Error("DER value truncated");
  const tag = buf[offset]!;
  let length = buf[offset + 1]!;
  let header = 2;
  if ((length & 0x80) !== 0) {
    const bytes = length & 0x7f;
    if (bytes === 0 || bytes > 4 || offset + 2 + bytes > buf.length) throw new Error("Invalid DER length");
    length = 0;
    for (let i = 0; i < bytes; i++) length = length * 256 + buf[offset + 2 + i]!;
    header = 2 + bytes;
  }
  const start = offset + header;
  const end = start + length;
  if (end > buf.length) throw new Error("DER value exceeds buffer");
  return { tag, content: buf.subarray(start, end), next: end };
}

function decodeOid(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  const first = bytes[0]!;
  const firstArc = Math.min(Math.floor(first / 40), 2);
  const parts: number[] = [firstArc, first - firstArc * 40];
  let value = 0;
  for (let i = 1; i < bytes.length; i++) {
    value = value * 128 + (bytes[i]! & 0x7f);
    if ((bytes[i]! & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join(".");
}

function decodeName(buf: Uint8Array): string {
  const parts: string[] = [];
  let pos = 0;
  while (pos < buf.length) {
    const set = readTlv(buf, pos);
    if (set.tag !== 0x31) break;
    let inner = 0;
    while (inner < set.content.length) {
      const attr = readTlv(set.content, inner);
      if (attr.tag !== 0x30) break;
      const oidTlv = readTlv(attr.content, 0);
      const valueTlv = readTlv(attr.content, oidTlv.next);
      const oid = decodeOid(oidTlv.content);
      const value = new TextDecoder("utf8").decode(valueTlv.content);
      parts.push(`${OID_NAMES[oid] ?? oid}=${value}`);
      inner = attr.next;
    }
    pos = set.next;
  }
  return parts.join(", ");
}

function decodeTime(bytes: Uint8Array): string | null {
  const raw = new TextDecoder("ascii").decode(bytes);
  if (!raw) return null;
  const match = raw.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
  if (!match) return null;
  const year = Number(match[1]) >= 50 ? 1900 + Number(match[1]) : 2000 + Number(match[1]);
  const iso = `${year}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}Z`;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

export function parseX509(der: Uint8Array): X509Info {
  const cert = readTlv(der, 0);
  if (cert.tag !== 0x30) throw new Error("Not an X.509 certificate: expected SEQUENCE");
  const tbs = readTlv(cert.content, 0);
  if (tbs.tag !== 0x30) throw new Error("Not an X.509 certificate: invalid tbsCertificate");

  let pos = 0;
  let version = 1;
  const first = readTlv(tbs.content, pos);
  if (first.tag === 0xa0) {
    const inner = readTlv(first.content, 0);
    version = inner.content[0]! + 1;
    pos = first.next;
  }

  const serialTlv = readTlv(tbs.content, pos);
  const serial = [...serialTlv.content].map((b) => b.toString(16).padStart(2, "0")).join("");
  pos = serialTlv.next;
  const signatureTlv = readTlv(tbs.content, pos);
  const sigAlgTlv = readTlv(signatureTlv.content, 0);
  const signatureAlgorithm = OID_NAMES[decodeOid(sigAlgTlv.content)] ?? decodeOid(sigAlgTlv.content);
  pos = signatureTlv.next;
  const issuerTlv = readTlv(tbs.content, pos);
  const issuer = decodeName(issuerTlv.content);
  pos = issuerTlv.next;
  const validityTlv = readTlv(tbs.content, pos);
  const beforeTlv = readTlv(validityTlv.content, 0);
  const afterTlv = readTlv(validityTlv.content, beforeTlv.next);
  pos = validityTlv.next;
  const subjectTlv = readTlv(tbs.content, pos);
  const subject = decodeName(subjectTlv.content);
  pos = subjectTlv.next;
  // Skip subjectPublicKeyInfo; extension handling below is best effort.
  const keyTlv = readTlv(tbs.content, pos);
  pos = keyTlv.next;

  const san: string[] = [];
  while (pos + 2 <= tbs.content.length) {
    const section = readTlv(tbs.content, pos);
    if (section.tag === 0xa3 && san.length === 0) {
      const extensions = readTlv(section.content, 0);
      let epos = 0;
      while (epos + 2 <= extensions.content.length) {
        const ext = readTlv(extensions.content, epos);
        const e = readTlv(ext.content, 0);
        const oidTlv = readTlv(e.content, 0);
        const oid = decodeOid(oidTlv.content);
        if (oid === "2.5.29.17") {
          const octets = readTlv(e.content, oidTlv.next);
          const value = readTlv(octets.content, 0);
          let vpos = 0;
          while (vpos + 2 <= value.content.length) {
            const entry = readTlv(value.content, vpos);
            const text = new TextDecoder("utf8").decode(entry.content);
            if (text) san.push(text);
            vpos = entry.next;
          }
        }
        epos = ext.next;
      }
    }
    pos = section.next;
  }

  return {
    version,
    serial,
    issuer,
    subject,
    signatureAlgorithm,
    notBefore: decodeTime(beforeTlv.content),
    notAfter: decodeTime(afterTlv.content),
    san,
    fingerprintSha256: createHash("sha256").update(der).digest("hex"),
    derBytes: der.length,
  };
}
