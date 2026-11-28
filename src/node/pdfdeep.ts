/** Node-only PDF stream decoder: expands FlateDecode streams for string inventory. */
import { inflateRawSync } from "node:zlib";

export interface PdfDeepInfo {
  streams: number;
  decoded: number;
  strings: string[];
}

export function parsePdfDeep(buf: Uint8Array): PdfDeepInfo {
  const latin = new TextDecoder("latin1").decode(buf);
  const strings: string[] = [];
  let streams = 0;
  let decoded = 0;
  const pattern = /stream\r?\n/g;

  for (const match of latin.matchAll(pattern)) {
    const start = match.index + match[0].length;
    const end = latin.indexOf("endstream", start);
    if (end === -1) break;
    streams += 1;
    const dictionary = latin.slice(Math.max(0, start - 512), start);
    if (!dictionary.includes("/FlateDecode")) continue;
    const raw = buf.subarray(start, end);
    try {
      const inflated = inflateRawSync(raw);
      if (inflated.length > 8 * 1024 * 1024) continue;
      decoded += 1;
      const text = new TextDecoder("latin1").decode(inflated);
      for (const run of text.match(/[\x20-\x7e]{6,}/g) ?? []) {
        if (strings.length < 100) strings.push(run.slice(0, 512));
      }
    } catch {
      continue;
    }
  }

  return { streams, decoded, strings };
}
