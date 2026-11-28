/** Timeline view of an investigation case. */
import type { Case, CaseEvidence } from "./case.js";

export interface CaseTimelineEntry {
  time: string;
  file: string;
  sha256: string;
  format: string;
  notes?: string;
}

export function caseTimeline(current: Case): CaseTimelineEntry[] {
  if (current.version !== 1) throw new Error(`Unsupported case version: ${current.version}`);
  return [...current.evidence]
    .sort((a, b) => a.addedAt.localeCompare(b.addedAt))
    .map((entry: CaseEvidence) => ({
      time: entry.addedAt,
      file: entry.file,
      sha256: entry.sha256,
      format: entry.format,
      ...(entry.notes ? { notes: entry.notes } : {}),
    }));
}

export function timelineToMarkdown(entries: CaseTimelineEntry[]): string {
  const lines = ["# Case timeline", "", "| Time | File | Format | SHA-256 | Notes |", "| --- | --- | --- | --- | --- |"];
  for (const entry of entries) {
    lines.push(`| ${entry.time} | ${entry.file} | ${entry.format} | \`${entry.sha256}\` | ${entry.notes ?? "-"} |`);
  }
  lines.push("");
  return lines.join("\n");
}
