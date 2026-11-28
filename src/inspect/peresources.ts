/** PE resource tree reader: type/name/language hierarchy and data entries. */
import { createHash } from "node:crypto";
import { parsePe } from "../binary/pe.js";

export interface PeResource {
  type: string;
  name: string;
  languageId: number;
  rva: number;
  size: number;
  sha256: string;
}

const TYPE_NAMES: Record<number, string> = {
  1: "cursor", 2: "bitmap", 3: "icon", 4: "menu", 5: "dialog", 6: "string",
  7: "fontdir", 8: "font", 9: "accelerator", 10: "version", 11: "dlginclude",
  12: "plugplay", 13: "vxd", 14: "anicursor", 15: "an icon", 16: "manifest",
  17: "group-cursor", 18: "group-icon", 19: "html", 24: "group-icon",
};

export function parsePeResources(buf: Uint8Array): PeResource[] {
  const pe = parsePe(buf);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const peOffset = dv.getUint32(0x3c, true);
  const opt = peOffset + 24;
  const isPlus = dv.getUint16(opt, true) === 0x20b;
  const dirBase = opt + (isPlus ? 112 : 96) + 2 * 8;
  const rva = dv.getUint32(dirBase, true) >>> 0;
  if (rva === 0) return [];

  const toOffset = (address: number): number | null => {
    for (const section of pe.sections) {
      const extent = Math.max(section.virtualSize, section.sizeOfRawData);
      if (address >= section.virtualAddress && address < section.virtualAddress + extent) {
        const offset = address + section.pointerToRawData - section.virtualAddress;
        return offset >= 0 && offset < buf.length ? offset : null;
      }
    }
    return null;
  };

  const rootOffset = toOffset(rva);
  if (rootOffset === null) return [];

  const u16 = (offset: number) => dv.getUint16(offset, true) >>> 0;
  const u32 = (offset: number) => dv.getUint32(offset, true) >>> 0;
  const nameAt = (offset: number): string => {
    if (offset < buf.length) {
      const length = u16(offset);
      let s = "";
      for (let i = offset + 2; i < Math.min(offset + 2 + length * 2, buf.length); i += 2) {
        s += String.fromCharCode(u16(i));
      }
      return s;
    }
    return String(offset);
  };

  const entries: PeResource[] = [];
  const walkDirectory = (offset: number, depth: number, type: string, name: string): void => {
    if (depth > 3 || offset + 16 > buf.length || entries.length >= 200) return;
    const count = u16(offset + 12) + u16(offset + 14);
    for (let i = 0; i < Math.min(count, 512); i++) {
      const entryOffset = offset + 16 + i * 8;
      if (entryOffset + 8 > buf.length) break;
      const idOrName = u32(entryOffset);
      const child = u32(entryOffset + 4);
      const label = (idOrName & 0x80000000) !== 0
        ? nameAt(idOrName & 0x7fffffff)
        : String(idOrName & 0xffff);
      if ((child & 0x80000000) !== 0) {
        const next = toOffset(rva + (child & 0x7fffffff));
        if (next === null) continue;
        if (depth === 0) walkDirectory(next, 1, TYPE_NAMES[idOrName] ?? label, "");
        else if (depth === 1) walkDirectory(next, 2, type, label);
        else walkDirectory(next, 3, type, name);
        continue;
      }
      const dataOffset = toOffset(child);
      if (dataOffset === null || dataOffset + 16 > buf.length) continue;
      const dataRva = u32(dataOffset);
      const dataSize = u32(dataOffset + 4);
      const actual = toOffset(dataRva);
      if (actual === null || dataSize === 0 || dataSize > buf.length) continue;
      const hash = createHash("sha256").update(buf.subarray(actual, Math.min(actual + dataSize, buf.length))).digest("hex");
      entries.push({
        type: depth >= 1 ? type : label,
        name: depth >= 2 ? name : label,
        languageId: depth >= 3 ? Number(label) || 0 : 0,
        rva: dataRva,
        size: dataSize,
        sha256: hash,
      });
    }
  };

  walkDirectory(rootOffset, 0, "", "");
  return entries;
}
