/** Block-wise entropy heatmap for locating packed or encrypted regions. */
import { shannonEntropy, round3 } from "../core/entropy.js";

export interface HeatmapCell {
  offset: number;
  size: number;
  entropy: number;
  level: "low" | "medium" | "high" | "very-high";
}

export function entropyHeatmap(buf: Uint8Array, blockSize = 4096): HeatmapCell[] {
  if (!Number.isInteger(blockSize) || blockSize < 64 || blockSize > 1024 * 1024) {
    throw new Error("blockSize must be between 64 and 1048576");
  }
  const cells: HeatmapCell[] = [];
  for (let offset = 0; offset < buf.length; offset += blockSize) {
    const block = buf.subarray(offset, Math.min(offset + blockSize, buf.length));
    const entropy = round3(shannonEntropy(block));
    cells.push({
      offset,
      size: block.length,
      entropy,
      level: entropy < 4 ? "low" : entropy < 6.5 ? "medium" : entropy < 7.5 ? "high" : "very-high",
    });
  }
  return cells;
}

export function heatmapToMarkdown(cells: HeatmapCell[]): string {
  const lines = ["# Entropy heatmap", "", "| Offset | Size | Entropy | Level |", "| --- | --- | --- | --- |"];
  for (const cell of cells) lines.push(`| ${cell.offset} | ${cell.size} | ${cell.entropy} | ${cell.level} |`);
  lines.push("");
  return lines.join("\n");
}
