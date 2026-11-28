/** Output profiles for reports: brief removes bulky detail, forensic keeps everything. */
import type { AnalysisReport } from "../core/analyze-buffer.js";

export type OutputProfile = "brief" | "full" | "forensic";

export function applyProfile(report: AnalysisReport, profile: OutputProfile): AnalysisReport {
  if (profile === "full" || profile === "forensic") return report;
  return {
    ...report,
    layout: null,
    highEntropyRegions: report.highEntropyRegions.slice(0, 5),
    strings: {
      total: report.strings.total,
      categories: report.strings.categories.map((category) => ({ ...category, samples: category.samples.slice(0, 2) })),
    },
    javascript: report.javascript
      ? {
        ...report.javascript,
        secrets: report.javascript.secrets.slice(0, 10),
        urls: report.javascript.urls.slice(0, 10),
        endpoints: report.javascript.endpoints.slice(0, 10),
      }
      : null,
  };
}
