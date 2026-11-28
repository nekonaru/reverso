/** Android binary XML and resource string inspector. Node-only: uses zlib for compressed ZIP entries. */
import { listArchive } from "../archive/zip.js";
import { readZipEntry } from "./ooxml.js";

export interface ApkInfo {
  files: number;
  manifest: {
    packageName: string | null;
    versionCode: string | null;
    versionName: string | null;
    permissions: string[];
    activities: string[];
    services: string[];
  };
  resources: string[];
  suspicious: string[];
}

const MAX_STRINGS = 300;

export function parseApk(buf: Uint8Array): ApkInfo {
  const listing = listArchive(buf);
  if (!listing) throw new Error("Not an APK: ZIP central directory not found");
  const names = new Set(listing.entries.map((entry) => entry.name.toLowerCase()));
  if (!names.has("androidmanifest.xml")) throw new Error("Not an APK: AndroidManifest.xml missing");

  const manifestBytes = readZipEntry(buf, "AndroidManifest.xml") ?? new Uint8Array(0);
  const pool = readStringPool(manifestBytes);
  const manifest = parseManifest(manifestBytes, pool.strings);

  let resources: string[] = [];
  if (names.has("resources.arsc")) {
    const arsc = readZipEntry(buf, "resources.arsc") ?? new Uint8Array(0);
    resources = readStringPool(arsc).strings;
  }

  const suspicious = [...names].filter((name) =>
    /\.(exe|so|dll|dylib|jar|apk|xapk|dex|js|vbs|ps1)$/.test(name) && !name.startsWith("lib/"),
  ).slice(0, 50);

  return { files: listing.totalEntries, manifest, resources: resources.slice(0, MAX_STRINGS), suspicious };
}

interface StringPool {
  strings: string[];
  next: number;
}

/** Parses the first RES_STRING_POOL_TYPE chunk in an Android binary file. */
export function readStringPool(buf: Uint8Array, start = 0): StringPool {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const u16 = (offset: number) => dv.getUint16(offset, true) >>> 0;
  const u32 = (offset: number) => dv.getUint32(offset, true) >>> 0;

  let pos = start;
  while (pos + 8 <= buf.length) {
    const type = u16(pos);
    const headerSize = u16(pos + 2);
    const chunkSize = u32(pos + 4);
    if (headerSize < 8 || chunkSize < headerSize || pos + chunkSize > buf.length) break;
    if (type === 0x0001) {
      const stringCount = Math.min(u32(pos + 8), MAX_STRINGS);
      const flags = u32(pos + 16);
      const stringsStart = u32(pos + 20);
      const utf8 = (flags & 0x100) !== 0;
      const dataStart = pos + stringsStart;
      const strings: string[] = [];
      for (let i = 0; i < stringCount; i++) {
        const offset = u32(pos + headerSize + i * 4);
        let at = dataStart + offset;
        if (at >= buf.length) break;
        try {
          if (utf8) {
            at += 2; // utf16 length
            let byteLength = buf[at]!;
            if ((byteLength & 0x80) !== 0) {
              byteLength = ((byteLength & 0x7f) << 8) | buf[at + 1]!;
              at += 2;
            } else {
              at += 1;
            }
            strings.push(new TextDecoder("utf8").decode(buf.subarray(at, at + byteLength)));
          } else {
            const length = buf[at]! | (buf[at + 1]! << 8);
            at += 2;
            const bytes = buf.subarray(at, at + length * 2);
            let value = "";
            for (let j = 0; j + 1 < bytes.length; j += 2) value += String.fromCharCode(bytes[j]! | (bytes[j + 1]! << 8));
            strings.push(value);
          }
        } catch {
          strings.push("");
        }
      }
      return { strings, next: pos + chunkSize };
    }
    pos += chunkSize;
  }
  return { strings: [], next: pos };
}

function parseManifest(buf: Uint8Array, strings: string[]): ApkInfo["manifest"] {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const u16 = (offset: number) => dv.getUint16(offset, true) >>> 0;
  const u32 = (offset: number) => dv.getUint32(offset, true) >>> 0;

  const out: ApkInfo["manifest"] = {
    packageName: null,
    versionCode: null,
    versionName: null,
    permissions: [],
    activities: [],
    services: [],
  };
  const res = (index: number): string => (index < strings.length ? strings[index] ?? "" : "");

  let pos = readStringPool(buf).next;
  let currentTag = "";
  while (pos + 16 <= buf.length) {
    const type = u16(pos);
    const size = u32(pos + 4);
    if (size < 16 || pos + size > buf.length) break;
    if (type === 0x0100) {
      const nameIndex = u32(pos + 16);
      currentTag = res(nameIndex);
      const attributeStart = u16(pos + 20);
      const attributeSize = u16(pos + 22);
      const count = Math.min(u16(pos + 24), 64);
      const attrs = new Map<string, string>();
      for (let i = 0; i < count; i++) {
        const a = pos + attributeStart + i * attributeSize;
        if (a + 20 > buf.length) break;
        const attrName = res(u32(a + 4));
        const raw = u32(a + 8);
        attrs.set(attrName.split(":").pop() ?? attrName, raw === 0xffffffff ? "" : res(raw));
      }
      if (currentTag === "manifest") {
        out.packageName = attrs.get("package") ?? null;
        out.versionCode = attrs.get("versionCode") ?? null;
        out.versionName = attrs.get("versionName") ?? null;
      } else if (currentTag === "uses-permission" && attrs.get("name")) {
        out.permissions.push(attrs.get("name")!);
      } else if (currentTag === "activity" && attrs.get("name")) {
        out.activities.push(attrs.get("name")!);
      } else if (currentTag === "service" && attrs.get("name")) {
        out.services.push(attrs.get("name")!);
      }
    } else if (type === 0x0101) {
      currentTag = "";
    }
    pos += size;
  }
  return out;
}
