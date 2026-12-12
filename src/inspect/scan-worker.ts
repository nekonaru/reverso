/** Worker thread entry for parallel directory scans. */
import { parentPort } from "node:worker_threads";
import { readFile } from "node:fs/promises";
import { analyzeBuffer } from "../core/analyze-buffer.js";
import { buildScanEntry } from "./scan.js";

const port = parentPort;
if (port) {
  port.on("message", async (message: { file: string; rel: string }) => {
    try {
      const buf = await readFile(message.file);
      const report = analyzeBuffer(buf, message.file);
      port.postMessage({ ok: true, entry: buildScanEntry(message.rel, buf, report) });
    } catch (error) {
      port.postMessage({ ok: false, error: (error as Error).message });
    }
  });
}
