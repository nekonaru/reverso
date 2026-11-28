import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { handleMessage, type JsonRpcMessage } from "../src/mcp/server.js";

let dir: string;
let file: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "reverso-mcp-"));
  file = join(dir, "sample.bin");
  await writeFile(file, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]), Buffer.from("hello reverso\x00", "ascii")]));
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function rpc(method: string, params?: Record<string, unknown>, id: number | string = 1): Promise<JsonRpcMessage | null> {
  return handleMessage({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) });
}

describe("MCP server", () => {
  it("answers initialize with protocol version and server info", async () => {
    const response = await rpc("initialize");
    const result = response?.result as { protocolVersion: string; serverInfo: { name: string } };
    expect(result.protocolVersion).toBe("2025-06-18");
    expect(result.serverInfo.name).toBe("reverso");
  });

  it("answers ping", async () => {
    const response = await rpc("ping");
    expect(response?.result).toEqual({});
  });

  it("lists all 31 tools", async () => {
    const response = await rpc("tools/list");
    const result = response?.result as { tools: Array<{ name: string }> };
    const names = result.tools.map((t) => t.name);
    expect(names).toEqual(expect.arrayContaining([
      "reverso_analyze",
      "reverso_strings",
      "reverso_entropy",
      "reverso_format",
      "reverso_layout",
      "reverso_hardening",
      "reverso_archive_list",
      "reverso_js_analyze",
      "reverso_find_bytes",
      "reverso_wasm",
      "reverso_dex",
      "reverso_scan",
      "reverso_diff",
      "reverso_hex",
      "reverso_pcap",
      "reverso_jwt",
      "reverso_match",
      "reverso_fuzzy",
      "reverso_pdf",
      "reverso_pyinstaller",
      "reverso_lnk",
      "reverso_evm",
      "reverso_dotnet",
      "reverso_ooxml",
      "reverso_x509",
      "reverso_apk",
      "reverso_peresources",
      "reverso_rust",
      "reverso_pdfdeep",
      "reverso_heatmap",
      "reverso_evmcfg",
    ]));
    expect(result.tools).toHaveLength(31);
  });

  it("runs tools/call reverso_format on a file", async () => {
    const response = await rpc("tools/call", { name: "reverso_format", arguments: { path: file } });
    const result = response?.result as { content: Array<{ text: string }> };
    const payload = JSON.parse(result.content[0]!.text);
    expect(payload.format).toBe("elf64");
  });

  it("runs tools/call reverso_js_analyze with inline source", async () => {
    const response = await rpc("tools/call", { name: "reverso_js_analyze", arguments: { source: "eval('x'); // AKIAIOSFODNN7EXAMPLE" } });
    const result = response?.result as { content: Array<{ text: string }> };
    const payload = JSON.parse(result.content[0]!.text);
    expect(payload.suspiciousCalls).toContain("eval");
  });

  it("returns isError for unknown tools", async () => {
    const response = await rpc("tools/call", { name: "reverso_nope", arguments: {} });
    const result = response?.result as { isError: boolean; content: Array<{ text: string }> };
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toContain("Unknown tool");
  });

  it("returns a JSON-RPC error for unknown methods", async () => {
    const response = await rpc("does/not/exist");
    expect(response?.error?.code).toBe(-32601);
  });

  it("ignores notifications", async () => {
    expect(await handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" })).toBeNull();
  });

  it("runs tools/call reverso_find_bytes on a file", async () => {
    const response = await rpc("tools/call", { name: "reverso_find_bytes", arguments: { path: file, pattern: "7f 45 4c 46" } });
    const result = response?.result as { content: Array<{ text: string }> };
    const payload = JSON.parse(result.content[0]!.text);
    expect(payload.offsets).toContain(0);
  });

  it("runs tools/call reverso_hex with a small length", async () => {
    const response = await rpc("tools/call", { name: "reverso_hex", arguments: { path: file, length: 16 } });
    const result = response?.result as { content: Array<{ text: string }> };
    expect(JSON.parse(result.content[0]!.text).dump).toContain("00000000");
  });

  it("runs tools/call reverso_diff on two files", async () => {
    const other = join(dir, "other.bin");
    await writeFile(other, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 1, 1, 1, 0]), Buffer.from("different-content\x00", "ascii")]));
    const response = await rpc("tools/call", { name: "reverso_diff", arguments: { a: file, b: other } });
    const result = response?.result as { content: Array<{ text: string }> };
    const payload = JSON.parse(result.content[0]!.text);
    expect(payload.identical).toBe(false);
    expect(payload.differences.length).toBeGreaterThan(0);
  });

  it("runs tools/call reverso_scan on a directory", async () => {
    const response = await rpc("tools/call", { name: "reverso_scan", arguments: { path: dir, maxFiles: 10 } });
    const result = response?.result as { content: Array<{ text: string }> };
    const payload = JSON.parse(result.content[0]!.text);
    expect(payload.filesScanned).toBeGreaterThanOrEqual(1);
  });

  it("lists and reads MCP resources", async () => {
    const list = await rpc("resources/list");
    const resources = (list?.result as { resources: Array<{ uri: string }> }).resources;
    expect(resources.map((r) => r.uri)).toContain("reverso://rules/default");
    const read = await rpc("resources/read", { uri: "reverso://rules/default" });
    const contents = (read?.result as { contents: Array<{ text: string }> }).contents;
    expect(JSON.parse(contents[0]!.text)).toBeInstanceOf(Array);
  });

  it("runs tools/call reverso_jwt on a token", async () => {
    const token = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url") + "." +
      Buffer.from(JSON.stringify({ iss: "reverso", sub: "x" })).toString("base64url") + ".sig";
    const response = await rpc("tools/call", { name: "reverso_jwt", arguments: { token } });
    const result = response?.result as { content: Array<{ text: string }> };
    const payload = JSON.parse(result.content[0]!.text);
    expect(payload.algorithm).toBe("HS256");
    expect(payload.signatureVerified).toBe(false);
  });

  it("runs tools/call reverso_match on inline content", async () => {
    const content = Buffer.from("UPX! packed data").toString("base64");
    const response = await rpc("tools/call", { name: "reverso_match", arguments: { content } });
    const result = response?.result as { content: Array<{ text: string }> };
    const payload = JSON.parse(result.content[0]!.text);
    expect(payload.matched).toContain("packer-upx");
  });

  it("runs tools/call reverso_fuzzy with two contents", async () => {
    const a = Buffer.from("common data ".repeat(50)).toString("base64");
    const b = Buffer.from("common data ".repeat(50)).toString("base64");
    const response = await rpc("tools/call", { name: "reverso_fuzzy", arguments: { content: a, contentB: b } });
    const result = response?.result as { content: Array<{ text: string }> };
    const payload = JSON.parse(result.content[0]!.text);
    expect(payload.similarity).toBe(100);
  });

  it("runs tools/call reverso_pcap on a capture", async () => {
    const { makePcap } = await import("./pcap-helper.js");
    const pcapPath = join(dir, "capture.pcap");
    await writeFile(pcapPath, makePcap());
    const response = await rpc("tools/call", { name: "reverso_pcap", arguments: { path: pcapPath } });
    const result = response?.result as { content: Array<{ text: string }> };
    const payload = JSON.parse(result.content[0]!.text);
    expect(payload.packets).toBe(3);
    expect(payload.protocols["tls"]).toBe(1);
  });

  it("reports a tool error for missing files without crashing", async () => {
    const response = await rpc("tools/call", { name: "reverso_format", arguments: { path: join(dir, "does-not-exist.bin") } });
    const result = response?.result as { isError: boolean };
    expect(result.isError).toBe(true);
  });
});
