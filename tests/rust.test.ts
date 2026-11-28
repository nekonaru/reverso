import { describe, it, expect } from "vitest";
import { parseRust } from "../src/inspect/rust.js";

describe("Rust fingerprint", () => {
  it("detects runtime markers and crate hints", () => {
    const data = new TextEncoder().encode(
      "rust_begin_unwind rustc 1.78.0 /home/user/.cargo/registry/src/serde-1.0.190/src/lib.rs library/std/src/panic.rs",
    );
    const info = parseRust(data);
    expect(info.detected).toBe(true);
    expect(info.versionGuess).toBe("1.78.0");
    expect(info.crateHints).toContain("serde@1.0.190");
  });

  it("returns false for unrelated data", () => {
    expect(parseRust(new TextEncoder().encode("plain text")).detected).toBe(false);
  });
});
