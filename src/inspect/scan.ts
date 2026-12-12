/** Recursive directory triage: analyze every eligible file and summarize. */

import { readdir, readFile, stat, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { cpus } from "node:os";
import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import { MAX_INPUT_BYTES } from "../core/analyze.js";
import { analyzeBuffer, type AnalysisReport } from "../core/analyze-buffer.js";
import { fuzzyHash } from "./fuzzy.js";

export interface ScanEntry {
  file: string;
  sizeBytes: number;
  format: string;
  entropy: number;
  sha256: string;
  packerSignals: string[];
  imphash?: string;
  richHash?: string;
  buildId?: string;
  pdbPath?: string;
  uuid?: string;
  fuzzy?: string;
}

export interface ScanReport {
  root: string;
  filesScanned: number;
  truncated: boolean;
  skipped: Array<{ file: string; reason: string }>;
  errors: Array<{ file: string; error: string }>;
  byFormat: Record<string, number>;
  entries: ScanEntry[];
}

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "coverage", ".reverso-cache"]);
const DEFAULT_MAX_FILES = 200;
const HARD_MAX_FILES = 1000;

/** Scans a directory recursively. Unreadable or oversized files are skipped, never fatal. */
export interface ScanCache {
  version: 1;
  files: Record<string, { mtimeMs: number; sizeBytes: number; entry: ScanEntry }>;
}

export function buildScanEntry(relFile: string, buf: Uint8Array, report: AnalysisReport): ScanEntry {
  const fuzzy = fuzzyHash(buf).hash.split(":").slice(2).join(":");
  return {
    file: relFile,
    sizeBytes: report.sizeBytes,
    format: report.format.format,
    entropy: report.entropy,
    sha256: report.hashes.sha256,
    packerSignals: report.packerSignals,
    ...(report.layout?.pe?.imphash ? { imphash: report.layout.pe.imphash } : {}),
    ...(report.layout?.pe?.rich?.richHash ? { richHash: report.layout.pe.rich.richHash } : {}),
    ...(report.layout?.pe?.pdbPath ? { pdbPath: report.layout.pe.pdbPath } : {}),
    ...(report.layout?.elf?.buildId ? { buildId: report.layout.elf.buildId } : {}),
    ...(report.layout?.macho?.uuid ? { uuid: report.layout.macho.uuid } : {}),
    ...(fuzzy ? { fuzzy } : {}),
  };
}

export async function scanDirectory(root: string, maxFiles = DEFAULT_MAX_FILES, cachePath?: string, concurrency = 4): Promise<ScanReport> {
  const limit = Math.min(Math.max(Math.floor(maxFiles), 1), HARD_MAX_FILES);
  const rootStat = await stat(root);
  if (!rootStat.isDirectory()) throw new Error(`Not a directory: ${root}`);

  let cache: ScanCache | null = null;
  if (cachePath) {
    try {
      const parsed = JSON.parse(await readFile(cachePath, "utf8")) as ScanCache;
      if (parsed.version === 1 && typeof parsed.files === "object") cache = parsed;
    } catch {
      cache = null;
    }
  }

  const files: string[] = [];
  const skipped: ScanReport["skipped"] = [];
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (files.length >= limit * 4 || depth > 16) return;
    let items;
    try {
      items = await readdir(dir, { withFileTypes: true });
    } catch {
      return; // Unreadable directory: skip silently, the caller lists gaps via `skipped` when relevant.
    }
    for (const item of items) {
      if (files.length >= limit * 4) return;
      const full = join(dir, item.name);
      if (item.isDirectory()) {
        if (SKIP_DIRS.has(item.name)) continue;
        await walk(full, depth + 1);
        continue;
      }
      if (!item.isFile()) continue;
      files.push(full);
    }
  };
  await walk(root, 0);

  files.sort();

  type ScanItem =
    | { kind: "stat-error"; rel: string }
    | { kind: "oversized"; rel: string }
    | { kind: "cached"; rel: string; entry: ScanEntry; mtimeMs: number; size: number }
    | { kind: "analyze"; file: string; rel: string; mtimeMs: number; size: number };

  const items: ScanItem[] = [];
  for (const file of files) {
    const rel = relative(root, file).split(sep).join("/");
    let fileStat;
    try {
      fileStat = await stat(file);
    } catch {
      items.push({ kind: "stat-error", rel });
      continue;
    }
    if (fileStat.size > MAX_INPUT_BYTES) {
      items.push({ kind: "oversized", rel });
      continue;
    }
    const cached = cache?.files[rel];
    if (cached && cached.mtimeMs === fileStat.mtimeMs && cached.sizeBytes === fileStat.size) {
      items.push({ kind: "cached", rel, entry: cached.entry, mtimeMs: fileStat.mtimeMs, size: fileStat.size });
      continue;
    }
    items.push({ kind: "analyze", file, rel, mtimeMs: fileStat.mtimeMs, size: fileStat.size });
  }

  const entries: ScanEntry[] = [];
  const errors: ScanReport["errors"] = [];
  const byFormat: Record<string, number> = {};
  let processed = 0;

  const analyzeOne = async (item: Extract<ScanItem, { kind: "analyze" }>): Promise<ScanEntry> => {
    const buf = await readFile(item.file);
    return buildScanEntry(item.rel, buf, analyzeBuffer(buf, item.file));
  };

  const workers = Math.max(1, Math.min(concurrency, cpus().length - 1 || 1, 8));
  const batchSize = Math.max(8, workers * 4);
  let cursor = 0;
  while (cursor < items.length && processed < limit) {
    const chunkIndexes: number[] = [];
    let end = cursor;
    while (end < items.length && chunkIndexes.length < batchSize) {
      if (items[end]!.kind === "analyze") chunkIndexes.push(end);
      end += 1;
    }
    const results = new Map<number, { entry?: ScanEntry; error?: string }>();
    if (chunkIndexes.length > 0) {
      try {
        await analyzeBatchParallel(chunkIndexes.map((index) => items[index] as Extract<ScanItem, { kind: "analyze" }>), workers, results, chunkIndexes);
      } catch {
        for (const index of chunkIndexes) {
          if (results.has(index)) continue;
          try {
            results.set(index, { entry: await analyzeOne(items[index] as Extract<ScanItem, { kind: "analyze" }>) });
          } catch (error) {
            results.set(index, { error: (error as Error).message });
          }
        }
      }
    }
    for (let i = cursor; i < end && processed < limit; i++) {
      const item = items[i]!;
      if (item.kind === "stat-error") {
        errors.push({ file: item.rel, error: "stat failed" });
      } else if (item.kind === "oversized") {
        skipped.push({ file: item.rel, reason: `exceeds ${MAX_INPUT_BYTES} bytes` });
      } else if (item.kind === "cached") {
        entries.push(item.entry);
        byFormat[item.entry.format] = (byFormat[item.entry.format] ?? 0) + 1;
        processed += 1;
      } else {
        const result = results.get(i);
        if (result?.entry) {
          entries.push(result.entry);
          if (cache) cache.files[item.rel] = { mtimeMs: item.mtimeMs, sizeBytes: item.size, entry: result.entry };
          byFormat[result.entry.format] = (byFormat[result.entry.format] ?? 0) + 1;
          processed += 1;
        } else {
          errors.push({ file: item.rel, error: result?.error ?? "analysis failed" });
        }
      }
    }
    cursor = end;
  }

  if (cachePath && cache) {
    try {
      await writeFile(cachePath, JSON.stringify(cache, null, 2));
    } catch {
      // Cache is an optimization; failure to write it is not fatal.
    }
  }

  return {
    root,
    filesScanned: entries.length,
    truncated: files.length > entries.length + skipped.length,
    skipped,
    errors,
    byFormat,
    entries,
  };
}

interface AnalyzeItem {
  file: string;
  rel: string;
}

/**
 * Analyzes a batch in parallel worker threads. Throws when workers are not
 * available so the caller can fall back to sequential analysis. Per-file
 * failures are returned as error results instead of failing the batch.
 */
async function analyzeBatchParallel(
  batch: AnalyzeItem[],
  concurrency: number,
  results: Map<number, { entry?: ScanEntry; error?: string }>,
  indexes: number[],
): Promise<void> {
  const workerPath = fileURLToPath(new URL("./scan-worker.js", import.meta.url));
  if (!existsSync(workerPath)) throw new Error("scan worker unavailable");

  let cursor = 0;
  const lanes = Math.max(1, Math.min(concurrency, batch.length));
  const runLane = async (): Promise<void> => {
    const worker = new Worker(workerPath);
    try {
      while (cursor < batch.length) {
        const position = cursor;
        cursor += 1;
        const item = batch[position]!;
        const outcome = await new Promise<{ entry?: ScanEntry; error?: string }>((resolve, reject) => {
          const onMessage = (message: { ok: boolean; entry?: ScanEntry; error?: string }): void => {
            worker.off("error", onError);
            resolve(message.ok && message.entry ? { entry: message.entry } : { error: message.error ?? "analysis failed" });
          };
          const onError = (error: Error): void => {
            worker.off("message", onMessage);
            reject(error);
          };
          worker.once("message", onMessage);
          worker.once("error", onError);
          worker.postMessage({ file: item.file, rel: item.rel });
        });
        results.set(indexes[position]!, outcome);
      }
    } finally {
      await worker.terminate();
    }
  };
  await Promise.all(Array.from({ length: lanes }, () => runLane()));
}

export function scanReportToMarkdown(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`# Reverso scan: ${report.root}`);
  lines.push("");
  lines.push(`- **Files analyzed:** ${report.filesScanned}${report.truncated ? " (truncated)" : ""}`);
  lines.push(`- **Errors:** ${report.errors.length}, **skipped:** ${report.skipped.length}`);
  lines.push("");
  lines.push("## Formats");
  lines.push("");
  for (const [format, count] of Object.entries(report.byFormat).sort((a, b) => b[1] - a[1])) {
    lines.push(`- **${format}:** ${count}`);
  }
  lines.push("");
  if (report.entries.length > 0) {
    lines.push("## Files");
    lines.push("");
    lines.push("| File | Format | Size | Entropy | Packer signals |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const entry of report.entries) {
      const signals = entry.packerSignals.length > 0 ? entry.packerSignals.join("; ") : "-";
      lines.push(`| ${entry.file} | ${entry.format} | ${entry.sizeBytes} | ${entry.entropy} | ${signals} |`);
    }
    lines.push("");
  }
  return lines.join("\n");
}
