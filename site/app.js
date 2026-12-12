/* Progressive enhancement: clipboard copy and the local Web Worker analyzer. */

document.querySelectorAll(".copy-button").forEach((button) => {
  button.addEventListener("click", async () => {
    if (!(button instanceof HTMLButtonElement)) return;
    const text = button.getAttribute("data-copy") ?? "";
    const original = button.textContent;
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied";
      button.setAttribute("data-state", "done");
    } catch {
      button.textContent = "Failed";
      button.setAttribute("data-state", "error");
    } finally {
      window.setTimeout(() => {
        button.textContent = original;
        button.removeAttribute("data-state");
      }, 1500);
    }
  });
});

const toolSelect = document.getElementById("tool-select");
const fileInput = document.getElementById("file-input");
const file2Input = document.getElementById("file2-input");
const secondFileWrap = document.getElementById("second-file-wrap");
const patternWrap = document.getElementById("pattern-wrap");
const patternInput = document.getElementById("pattern-input");
const runButton = document.getElementById("run-button");
const status = document.getElementById("online-status");
const resultCode = document.getElementById("result-code");
const copyResult = document.getElementById("copy-result");
const downloadResult = document.getElementById("download-result");
const historyList = document.getElementById("history-list");
const clusterList = document.getElementById("cluster-list");
const sessionResults = [];

const renderClusters = () => {
  if (!(clusterList instanceof HTMLUListElement)) return;
  const groups = new Map();
  const add = (kind, key, label) => {
    if (!key) return;
    const id = `${kind}:${key}`;
    if (!groups.has(id)) groups.set(id, { kind, files: [] });
    const group = groups.get(id);
    if (!group.files.includes(label)) group.files.push(label);
  };
  for (const item of sessionResults) {
    const r = item.result;
    if (!r || typeof r !== "object") continue;
    add("exact", r.hashes?.sha256, item.label);
    add("imphash", r.layout?.pe?.imphash, item.label);
    add("rich", r.layout?.pe?.rich?.richHash, item.label);
    add("pdb", r.layout?.pe?.pdbPath, item.label);
    add("build-id", r.layout?.elf?.buildId, item.label);
    add("uuid", r.layout?.macho?.uuid, item.label);
    add("fuzzy", typeof r.hash === "string" ? r.hash.split(":").slice(2).join(":") : null, item.label);
  }
  clusterList.replaceChildren();
  const shared = [...groups.values()].filter((group) => group.files.length > 1);
  if (shared.length === 0) {
    const li = document.createElement("li");
    li.textContent = "Analyze at least two related files to see clusters.";
    clusterList.append(li);
    return;
  }
  for (const group of shared) {
    const li = document.createElement("li");
    li.textContent = `${group.kind}: ${group.files.join(", ")}`;
    clusterList.append(li);
  }
};
renderClusters();
const rulesInput = document.getElementById("rules-input");
const rulesCheck = document.getElementById("rules-check");
const rulesStatus = document.getElementById("rules-status");

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("sw.js").catch(() => {
      // Offline support is optional; analysis still works online.
    });
  });
}

const loadHistory = () => {
  try {
    const raw = window.localStorage.getItem("reverso-history");
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.slice(0, 10) : [];
  } catch {
    return [];
  }
};

const renderHistory = () => {
  if (!(historyList instanceof HTMLUListElement)) return;
  historyList.replaceChildren();
  for (const item of loadHistory()) {
    const li = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = `${item.tool} - ${item.label}`;
    button.addEventListener("click", () => {
      resultCode.textContent = typeof item.result === "string" ? item.result : "";
      if (toolSelect instanceof HTMLSelectElement && typeof item.tool === "string") {
        toolSelect.value = item.tool;
        updateVisibility();
      }
      setStatus(`Restored ${item.label} from local history.`);
    });
    li.append(button);
    historyList.append(li);
  }
};
renderHistory();

if (toolSelect instanceof HTMLSelectElement && fileInput instanceof HTMLInputElement &&
    runButton instanceof HTMLButtonElement && status instanceof HTMLElement && resultCode instanceof HTMLElement) {
  const MAX_BYTES = 64 * 1024 * 1024;
  let worker = null;
  let nextId = 1;
  const pending = new Map();

  const getWorker = () => {
    if (worker) return worker;
    worker = new Worker("worker.js?v=5");
    worker.addEventListener("message", (event) => {
      const reply = event.data;
      const resolvePending = pending.get(reply.id);
      if (!resolvePending) return;
      pending.delete(reply.id);
      resolvePending(reply);
    });
    worker.addEventListener("error", () => {
      status.textContent = "The analyzer worker failed. Reload the page and try again.";
      runButton.disabled = false;
    });
    return worker;
  };

  const askWorker = (request) => new Promise((resolve, reject) => {
    try {
      const id = nextId++;
      pending.set(id, resolve);
      getWorker().postMessage({ id, request });
    } catch (error) {
      reject(error);
    }
  });

  const updateVisibility = () => {
    const tool = toolSelect.value;
    if (secondFileWrap instanceof HTMLElement) secondFileWrap.hidden = !(tool === "diff" || tool === "fuzzy");
    if (patternWrap instanceof HTMLElement) patternWrap.hidden = tool !== "find-bytes";
    if (fileInput instanceof HTMLInputElement) fileInput.multiple = false;
    runButton.textContent = tool === "diff" ? "Compare files" : tool === "fuzzy" ? "Compare fuzzy" : "Analyze file";
  };
  toolSelect.addEventListener("change", updateVisibility);
  updateVisibility();

  const readFile = async (input) => {
    const file = input instanceof HTMLInputElement ? input.files?.[0] : null;
    if (!file) throw new Error("Choose a file first.");
    if (file.size > MAX_BYTES) throw new Error("File exceeds the 64 MB browser cap.");
    return { bytes: new Uint8Array(await file.arrayBuffer()), label: file.name };
  };

  const setStatus = (message) => { status.textContent = message; };

  runButton.addEventListener("click", async () => {
    runButton.disabled = true;
    setStatus("Analyzing locally...");
    try {
      const first = await readFile(fileInput);
      const request = {
        tool: toolSelect.value,
        bytes: first.bytes,
        label: first.label,
        arg: patternInput instanceof HTMLInputElement ? patternInput.value.trim() : "",
      };
      if (request.tool === "evm") {
        request.arg = new TextDecoder().decode(first.bytes).trim();
      }
      if (request.tool === "diff" || request.tool === "fuzzy") {
        const second = await readFile(file2Input);
        request.otherBytes = second.bytes;
        request.otherLabel = second.label;
      }
      const reply = await askWorker(request);
      if (!reply.ok) throw new Error(reply.error || "Analysis failed.");
      resultCode.textContent = JSON.stringify(reply.result, null, 2);
      sessionResults.push({ label: request.label, result: reply.result });
      renderClusters();
      setStatus(`Done. ${request.label} analyzed in your browser.`);
      try {
        const history = loadHistory();
        history.unshift({
          tool: request.tool,
          label: request.label,
          result: (resultCode.textContent ?? "").slice(0, 100000),
          time: Date.now(),
        });
        window.localStorage.setItem("reverso-history", JSON.stringify(history.slice(0, 10)));
        renderHistory();
      } catch {
        setStatus(`Done. Local history could not be saved.`);
      }
    } catch (error) {
      resultCode.textContent = "";
      setStatus(error instanceof Error ? error.message : String(error));
    } finally {
      runButton.disabled = false;
    }
  });

  copyResult.addEventListener("click", async () => {
    if (!(copyResult instanceof HTMLButtonElement)) return;
    const original = copyResult.textContent;
    try {
      await navigator.clipboard.writeText(resultCode.textContent ?? "");
      copyResult.textContent = "Copied";
    } catch {
      copyResult.textContent = "Failed";
    } finally {
      window.setTimeout(() => { copyResult.textContent = original; }, 1500);
    }
  });

  downloadResult.addEventListener("click", () => {
    const blob = new Blob([resultCode.textContent ?? ""], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "reverso-report.json";
    link.click();
    URL.revokeObjectURL(url);
  });

  if (rulesCheck instanceof HTMLButtonElement) {
    rulesCheck.addEventListener("click", async () => {
      if (!(rulesInput instanceof HTMLTextAreaElement) || !(rulesStatus instanceof HTMLElement)) return;
      rulesCheck.disabled = true;
      rulesStatus.textContent = "Validating locally...";
      try {
        const reply = await askWorker({ tool: "validate-rules", bytes: new Uint8Array(0), label: "rules.json", arg: rulesInput.value });
        if (!reply.ok) throw new Error(reply.error || "Validation failed");
        rulesStatus.textContent = `Valid pack: ${reply.result.rules} rule(s).`;
      } catch (error) {
        rulesStatus.textContent = error instanceof Error ? error.message : String(error);
      } finally {
        rulesCheck.disabled = false;
      }
    });
  }
}
