// === CORRECT TAIL FOR scan.js ===
// This file contains the correct ending for scan.js
// Replace everything after line 854 in scan.js with this content

async function prefillActiveTabUrl() {
  const input = el("url-input");
  if (!input || input.value) return;
  const tabs = await getTabs({ active: true, currentWindow: true });
  const url = tabs[0]?.url;
  if (isScannableUrl(url)) input.value = url;
}

function bindFileNamePreview() {
  const input = el("file-input");
  const name = el("file-name");
  if (!input || !name) return;
  input.addEventListener("change", () => {
    const file = input.files?.[0];
    name.textContent = file ? file.name : "Click to choose file or drag and drop";
  });
}

async function runTextScan() {
  if (busy) {
    alert("A scan is already running. Please wait for completion.");
    return;
  }
  const textInput = el("text-input");
  const text = textInput?.value?.trim();
  if (!text) {
    alert("Please paste some text to scan.");
    return;
  }

  const context = el("text-context")?.value || "general";
  busy = true;
  setScanButtonsDisabled(true);
  setButtonText("scan-text-btn", "Scanning...");
  const session = createSession("Text Scan", 1);
  setStage("Scanning: Text", `${text.length} characters (${context})`);
  setStatus("Analyzing text for phishing indicators...");

  let pulseTimer = null;
  try {
    pulseTimer = beginProgressPulse(5, 80);
    const timeout = timeoutSignal(8000);
    const res = await fetch(`${API}/scan-text`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: text.slice(0, 50000), context }),
      signal: timeout.signal,
    });
    timeout.clear();
    clearInterval(pulseTimer);

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `HTTP ${res.status}`);
    }
    const result = await res.json();
    renderResult("text-result", result);
    recordSuccess(session, `text:${text.slice(0, 60)}...`, "text", result);
  } catch (error) {
    if (pulseTimer) clearInterval(pulseTimer);
    recordFailure(session, "text:scan", error);
    const box = el("text-result");
    if (box) {
      box.innerHTML = `<div class="text-[#ff4444] text-xs">Text scan failed: ${escapeHtml(error.message)}</div>`;
    }
  }

  finalizeSession(session);
  restoreButtonText("scan-text-btn");
}

function bindEvents() {
  const quickButton = el("quick-scan-btn");
  const fullButton = el("full-scan-btn");
  const customUrlButton = el("scan-url-btn");
  const urlInput = el("url-input");
  const fileButton = el("scan-file-btn");
  const textButton = el("scan-text-btn");

  if (quickButton) {
    quickButton.addEventListener("click", async () => {
      const targets = await buildQuickTargets();
      await runUrlBatchScan("Quick Scan", targets);
    });
  }

  if (fullButton) {
    fullButton.addEventListener("click", async () => {
      const targets = await buildFullTargets();
      await runUrlBatchScan("Full System Scan", targets);
    });
  }

  if (customUrlButton) {
    customUrlButton.addEventListener("click", runCustomUrlScan);
  }

  if (urlInput) {
    urlInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        runCustomUrlScan();
      }
    });
  }

  if (fileButton) {
    fileButton.addEventListener("click", runFileScan);
  }

  if (textButton) {
    textButton.addEventListener("click", runTextScan);
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  cacheButtonText();
  resetSessionUI();
  bindDetailsModal();
  bindEvents();
  bindFileNamePreview();
  await prefillActiveTabUrl();
});
