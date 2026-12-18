import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      exclude: ["src/cli.ts", "src/mcp/server.ts"],
      thresholds: {
        lines: 80,
        functions: 80,
        branches: 62,
        statements: 78,
      },
    },
  },
});
