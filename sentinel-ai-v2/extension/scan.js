/**
 * Sentinel AI - Scan Console
 * Quick scan, full scan, custom URL scan, and text scan with live telemetry.
 */

const API = "http://127.0.0.1:8000/api/v1";
const RING_CIRCUMFERENCE = 552.92;
const SCAN_BUTTON_IDS = ["quick-scan-btn", "full-scan-btn", "scan-url-btn", "scan-text-btn"];
const buttonTextCache = new Map();
const QUICK_SCAN_TARGET_LIMIT = 90;
const FULL_SCAN_TARGET_LIMIT = 420;
const QUICK_SCAN_WINDOW_MINUTES = 60;
const FULL_SCAN_DAYS = 60;

let activeSessionToken = 0;
let activeSession = null;
let lastCompletedSession = null;
let busy = false;

function el(id) {
  return document.getElementById(id);
}

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function timeoutSignal(ms) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  return {
    signal: controller.signal,
    clear: () => clearTimeout(timer),
  };
}

function hasChromeRuntime() {
  return typeof chrome !== "undefined" && !!chrome.runtime?.sendMessage;
}

function isScannableUrl(url) {
  // STRICT: Only scan real web URLs — never local files or browser-internal pages
  if (typeof url !== "string") return false;
  if (!url.startsWith("http://") && !url.startsWith("https://")) return false;
  // Reject browser-internal, extension, and localhost URLs
  if (
    url.startsWith("chrome://") || url.startsWith("chrome-extension://") ||
    url.startsWith("edge://") || url.startsWith("about:") ||
    url.startsWith("data:") || url.startsWith("blob:") ||
    url.startsWith("moz-extension://") || url.startsWith("ms-browser-extension://")
  ) return false;
  try {
    const host = new URL(url).hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host === "[::1]") return false;
  } catch { return false; }
  return true;
}

function isLocalOrInternalUrl(url) {
  if (typeof url !== "string") return true;
  if (url.startsWith("file://") || url.startsWith("chrome://") || url.startsWith("chrome-extension://")) return true;
  if (url.startsWith("edge://") || url.startsWith("about:") || url.startsWith("data:") || url.startsWith("blob:")) return true;
  if (url.startsWith("moz-extension://") || url.startsWith("ms-browser-extension://")) return true;
  try {
    const host = new URL(url).hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host === "[::1]") return true;
  } catch { return true; }
  return false;
}

function isHttpUrl(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

function shortTarget(text, max = 72) {
  const value = String(text || "");
  if (value.length <= max) return value;
  return `${value.slice(0, max - 3)}...`;
}

function makeTarget(url, kind = "url", source = "Browser", meta = {}) {
  return {
    url: String(url || ""),
    kind: String(kind || "url"),
    source: String(source || "Browser"),
    ...meta,
  };
}

function escapeHtml(value) {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function setProgress(percent) {
  const safePercent = clamp(Math.round(percent || 0), 0, 100);
  const text = el("scan-progress-text");
  const ring = el("scan-progress-ring");
  if (text) text.textContent = `${safePercent}%`;
  if (ring) {
    const offset = RING_CIRCUMFERENCE * (1 - safePercent / 100);
    ring.style.strokeDashoffset = String(offset);
  }
}

function setStage(stage, target) {
  const stageLabel = el("scan-stage-label");
  const targetLabel = el("scan-target-label");
  if (stageLabel) stageLabel.innerHTML = `<span class="w-2 h-2 rounded-full bg-[#00d2ff] pulse-secondary"></span>${stage}`;
  if (targetLabel) targetLabel.textContent = target || "No active scan";
}

function setStatus(note) {
  const noteEl = el("scan-status-note");
  if (noteEl) noteEl.textContent = note;
}

function setCounters({ safe, suspicious, dangerous }) {
  const safeEl = el("scan-safe-count");
  const suspiciousEl = el("scan-suspicious-count");
  const dangerousEl = el("scan-dangerous-count");
  if (safeEl) safeEl.textContent = String(safe || 0);
  if (suspiciousEl) suspiciousEl.textContent = String(suspicious || 0);
  if (dangerousEl) dangerousEl.textContent = String(dangerous || 0);
}

function setConfidence(confidencePercent, averageRisk, successCount, totalCount) {
  const score = clamp(Math.round(confidencePercent || 0), 0, 100);
  const text = el("scan-confidence-text");
  const bar = el("scan-confidence-bar");
  const caption = el("scan-confidence-caption");
  if (text) text.textContent = `${score}%`;
  if (bar) bar.style.width = `${score}%`;
  if (caption) {
    if (!successCount) {
      caption.textContent = "Awaiting scan telemetry.";
    } else {
      caption.textContent = `Avg risk ${averageRisk.toFixed(1)}/100 across ${successCount}/${totalCount} completed scans.`;
    }
  }
}

function setSessionId(sessionId) {
  const sessionEl = el("scan-session-id");
  if (sessionEl) sessionEl.textContent = `Session ID: ${sessionId || "-"}`;
}

function formatLocalTime(timestampSec) {
  const ms = Number(timestampSec || 0) * 1000;
  if (!ms) return "-";
  return new Date(ms).toLocaleString();
}

function getSessionForModal() {
  if (activeSession && activeSession.processed > 0) return activeSession;
  if (lastCompletedSession && lastCompletedSession.processed > 0) return lastCompletedSession;
  return null;
}

function closeDetailsModal() {
  const modal = el("scan-details-modal");
  if (!modal) return;
  modal.classList.add("hidden");
}

function openDetailsModal(bucket) {
  const modal = el("scan-details-modal");
  const titleEl = el("scan-modal-title");
  const metaEl = el("scan-modal-meta");
  const summaryEl = el("scan-modal-summary");
  const listEl = el("scan-modal-list");
  if (!modal || !titleEl || !metaEl || !summaryEl || !listEl) return;

  const session = getSessionForModal();
  const bucketTitle = bucket.charAt(0).toUpperCase() + bucket.slice(1);
  titleEl.textContent = `${bucketTitle} Scan Results`;

  if (!session) {
    metaEl.textContent = "No completed scan session yet.";
    summaryEl.textContent = "Run a scan first to view detailed target and threat information.";
    listEl.innerHTML = `<div class="rounded-md border border-[#31353f] bg-[#151922] p-3 text-[#a8b4c4]">No scan data available.</div>`;
    modal.classList.remove("hidden");
    return;
  }

  const allEvents = Array.isArray(session.events) ? session.events : [];
  const categoryEvents = allEvents.filter((item) => item.bucket === bucket);
  const threatCount = session.suspicious + session.dangerous;
  const warningCount = allEvents.reduce(
    (sum, item) => sum + (Array.isArray(item.warnings) ? item.warnings.length : 0),
    0
  );

  metaEl.textContent = `Session ${session.id} · ${session.mode} · Processed ${session.processed}/${session.total}`;
  summaryEl.textContent = `Threats found: ${threatCount} · Warning indicators: ${warningCount} · Category items: ${categoryEvents.length}`;

  if (!categoryEvents.length) {
    listEl.innerHTML = `<div class="rounded-md border border-[#31353f] bg-[#151922] p-3 text-[#a8b4c4]">No ${bucket} results in this scan session.</div>`;
    modal.classList.remove("hidden");
    return;
  }

  listEl.innerHTML = categoryEvents
    .map((item) => {
      const color = labelColor(item.label);
      const warnings = Array.isArray(item.warnings) ? item.warnings : [];
      const warningsHtml = warnings.length
        ? `<ul class="mt-2 space-y-1 text-[11px] text-[#c7d2df]">${warnings
            .map((warning) => `<li>• ${escapeHtml(warning)}</li>`)
            .join("")}</ul>`
        : `<p class="mt-2 text-[11px] text-[#a8b4c4]">No threat indicators reported for this target.</p>`;

      return `
        <div class="rounded-md border border-[#31353f] bg-[#151922] p-2.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.03)]">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <span class="text-[10px] font-bold uppercase tracking-wider" style="color:${color};">${escapeHtml(item.label)}</span>
            <span class="text-[10px] text-[#a8b4c4]">${escapeHtml(item.kind.toUpperCase())}${item.source ? ` - ${escapeHtml(item.source)}` : ""} - ${formatLocalTime(item.timestamp)}</span>
          </div>
          <p class="mt-1.5 text-[11px] font-medium text-[#dfe2ef] break-all">${escapeHtml(item.target)}</p>
          <p class="mt-1 text-[10px] text-[#b7c0cc]">Risk: ${Number(item.risk).toFixed(1)}/100 - Confidence: ${Math.round(Number(item.confidence) * 100)}%</p>
          ${warningsHtml}
        </div>
      `;
    })
    .join("");

  modal.classList.remove("hidden");
}

function bindDetailsModal() {
  const mappings = [
    { id: "scan-safe-card", bucket: "safe" },
    { id: "scan-suspicious-card", bucket: "suspicious" },
    { id: "scan-dangerous-card", bucket: "dangerous" },
  ];

  mappings.forEach(({ id, bucket }) => {
    const card = el(id);
    if (!card) return;
    const open = () => openDetailsModal(bucket);
    card.addEventListener("click", open);
    card.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        open();
      }
    });
  });

  const closeBtn = el("scan-modal-close");
  const backdrop = el("scan-details-backdrop");
  if (closeBtn) closeBtn.addEventListener("click", closeDetailsModal);
  if (backdrop) backdrop.addEventListener("click", closeDetailsModal);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeDetailsModal();
  });
}

function resetSessionUI() {
  setProgress(0);
  setStage("Ready to Scan", "No active scan");
  setStatus("System is in observation mode. No active scan running.");
  setCounters({ safe: 0, suspicious: 0, dangerous: 0 });
  setConfidence(0, 0, 0, 0);
  setSessionId("-");
  closeDetailsModal();
}

function cacheButtonText() {
  SCAN_BUTTON_IDS.forEach((id) => {
    const button = el(id);
    if (button) buttonTextCache.set(id, button.textContent || "");
  });
}

function setButtonText(id, text) {
  const button = el(id);
  if (!button) return;
  button.textContent = text;
}

function restoreButtonText(id) {
  const original = buttonTextCache.get(id);
  if (original !== undefined) setButtonText(id, original);
}

function setScanButtonsDisabled(disabled) {
  SCAN_BUTTON_IDS.forEach((id) => {
    const button = el(id);
    if (button) button.disabled = !!disabled;
  });
}

function getSeverityBucket(label) {
  const normalized = String(label || "").toLowerCase();
  if (normalized === "safe") return "safe";
  if (normalized === "suspicious") return "suspicious";
  return "dangerous";
}

function labelColor(label) {
  return {
    safe: "#39ff14",
    suspicious: "#ffa500",
    phishing: "#ff6b35",
    malware: "#ff4444",
  }[label] || "#ffa500";
}

function labelBackground(label) {
  return {
    safe: "rgba(57,255,20,0.1)",
    suspicious: "rgba(255,165,0,0.1)",
    phishing: "rgba(255,107,53,0.1)",
    malware: "rgba(255,68,68,0.1)",
  }[label] || "rgba(255,165,0,0.1)";
}

function labelBorder(label) {
  return {
    safe: "rgba(57,255,20,0.25)",
    suspicious: "rgba(255,165,0,0.25)",
    phishing: "rgba(255,107,53,0.25)",
    malware: "rgba(255,68,68,0.25)",
  }[label] || "rgba(255,165,0,0.25)";
}

function renderResult(boxId, result) {
  const box = el(boxId);
  if (!box || !result) return;
  const label = String(result.label || "suspicious").toLowerCase();
  const riskScore = clamp(Number(result.risk_score || 0), 0, 100);
  const confidence = clamp(Number(result.confidence || 0) * 100, 0, 100);
  const warnings = Array.isArray(result.warnings) ? result.warnings : [];

  const warningHtml = warnings
    .map(
      (warning) =>
        `<li class="flex gap-1.5 items-start"><span style="color:#ffa500;font-size:13px;" class="material-symbols-outlined flex-shrink-0">warning</span><span class="text-[11px] text-[#dfe2ef]/80">${String(warning)}</span></li>`
    )
    .join("");

  box.innerHTML = `
    <div class="rounded-xl p-4 border" style="background:${labelBackground(label)};border-color:${labelBorder(label)};">
      <div class="flex items-center justify-between mb-3">
        <span class="text-sm font-bold uppercase tracking-widest" style="color:${labelColor(label)};">${label}</span>
        <span class="text-xs text-[#859399]">Risk: <b style="color:${labelColor(label)};">${riskScore}/100</b></span>
      </div>
      <div class="mb-2">
        <div class="h-2 bg-[#31353f] rounded-full overflow-hidden">
          <div class="h-full rounded-full transition-all" style="width:${riskScore}%;background:${labelColor(label)};box-shadow:0 0 6px ${labelColor(label)}80;"></div>
        </div>
      </div>
      <p class="text-[10px] text-[#859399] mb-1">Confidence: ${Math.round(confidence)}%</p>
      ${warningHtml ? `<ul class="mt-2 space-y-1">${warningHtml}</ul>` : ""}
      <p class="text-[9px] text-[#859399] mt-3">Engine: ${String(result.engine || "Sentinel AI")} · ${new Date(Number(result.timestamp || Math.floor(Date.now() / 1000)) * 1000).toLocaleTimeString()}</p>
    </div>
  `;
}

function reportScanResult(payload) {
  if (!hasChromeRuntime()) return;
  chrome.runtime.sendMessage({ type: "RECORD_SCAN_RESULT", payload }, () => {});
}

async function postJson(path, body, timeoutMs = 12000) {
  const timeout = timeoutSignal(timeoutMs);
  try {
    const response = await fetch(`${API}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: timeout.signal,
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    return await response.json();
  } finally {
    timeout.clear();
  }
}

function backgroundScanUrl(url, options = {}) {
  return new Promise((resolve, reject) => {
    if (!hasChromeRuntime()) {
      reject(new Error("Extension runtime is unavailable."));
      return;
    }
    chrome.runtime.sendMessage(
      {
        type: "SCAN_URL",
        url,
        deep_scan: options.deepScan === true,
        allowBlock: options.allowBlock === true,
      },
      (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      if (!response?.ok || !response.result) {
        reject(new Error(response?.error || "No URL verdict was returned."));
        return;
      }
      resolve(response.result);
      }
    );
  });
}

function createSession(mode, totalTargets) {
  activeSessionToken += 1;
  const now = Date.now();
  closeDetailsModal();
  const session = {
    token: activeSessionToken,
    id: `S-${now.toString().slice(-7)}`,
    mode,
    total: Math.max(1, totalTargets),
    processed: 0,
    success: 0,
    failures: 0,
    safe: 0,
    suspicious: 0,
    dangerous: 0,
    riskSum: 0,
    confidenceSum: 0,
    events: [],
    failuresList: [],
    startedAt: Math.floor(now / 1000),
    endedAt: null,
  };
  activeSession = session;
  setSessionId(session.id);
  setCounters({ safe: 0, suspicious: 0, dangerous: 0 });
  setConfidence(0, 0, 0, session.total);
  setProgress(0);
  setStage(`Scanning: ${mode}`, "Preparing scan targets...");
  setStatus("Scan session initialized.");
  return session;
}

function isCurrentSession(session) {
  return !!session && session.token === activeSessionToken;
}

function refreshFromSession(session, currentTargetText) {
  if (!isCurrentSession(session)) return;

  const completion = clamp((session.processed / session.total) * 100, 0, 100);
  const avgRisk = session.success ? session.riskSum / session.success : 0;
  const avgConfidence = session.success ? (session.confidenceSum / session.success) * 100 : 0;
  setProgress(completion);
  setCounters({
    safe: session.safe,
    suspicious: session.suspicious,
    dangerous: session.dangerous,
  });
  setConfidence(avgConfidence, avgRisk, session.success, session.total);
  setStage(`Scanning: ${session.mode}`, currentTargetText || "Processing...");
  setStatus(
    `Processed ${session.processed}/${session.total} targets. Failures: ${session.failures}.`
  );
}

function recordSuccess(session, target, kind, result, source = "") {
  if (!isCurrentSession(session)) return;
  session.processed += 1;
  session.success += 1;
  const label = String(result?.label || "suspicious").toLowerCase();
  const bucket = getSeverityBucket(label);
  session[bucket] += 1;
  session.riskSum += Number(result?.risk_score || 0);
  session.confidenceSum += Number(result?.confidence || 0);
  const eventEntry = {
    target: String(target || "-"),
    kind: String(kind || "url"),
    label,
    bucket,
    risk: Number(result?.risk_score || 0),
    confidence: Number(result?.confidence || 0),
    warnings: Array.isArray(result?.warnings) ? result.warnings : [],
    timestamp: Number(result?.timestamp || Math.floor(Date.now() / 1000)),
    source: String(source || ""),
  };
  session.events.push(eventEntry);

  reportScanResult({
    source: `scan-${session.mode.toLowerCase().replaceAll(" ", "-")}`,
    kind,
    url: target,
    label,
    risk_score: Number(result?.risk_score || 0),
    timestamp: Number(result?.timestamp || Math.floor(Date.now() / 1000)),
  });

  refreshFromSession(session, shortTarget(target));
}

function recordFailure(session, target, error) {
  if (!isCurrentSession(session)) return;
  session.processed += 1;
  session.failures += 1;
  session.failuresList.push({
    target: String(target || "-"),
    error: String(error?.message || "Unknown scan error"),
    timestamp: Math.floor(Date.now() / 1000),
  });
  refreshFromSession(session, shortTarget(target));
  setStatus(`Issue while scanning ${shortTarget(target, 56)}: ${error.message}`);
}

function finalizeSession(session) {
  if (!isCurrentSession(session)) return;
  const avgRisk = session.success ? session.riskSum / session.success : 0;
  session.endedAt = Math.floor(Date.now() / 1000);
  lastCompletedSession = session;
  setProgress(100);
  setStage("Scan Completed", `${session.processed}/${session.total} targets processed`);
  setStatus(
    `Completed. Safe: ${session.safe}, Suspicious: ${session.suspicious}, Dangerous: ${session.dangerous}, Avg risk: ${avgRisk.toFixed(1)}/100, Failures: ${session.failures}.`
  );
  busy = false;
  setScanButtonsDisabled(false);
}

async function getTabs(queryInfo) {
  if (typeof chrome === "undefined" || !chrome.tabs?.query) return [];
  return new Promise((resolve) => {
    chrome.tabs.query(queryInfo, (tabs) => resolve(Array.isArray(tabs) ? tabs : []));
  });
}

function uniqueUrls(urls, maxItems) {
  const seen = new Set();
  const out = [];
  for (const url of urls) {
    if (!isScannableUrl(url)) continue;
    if (seen.has(url)) continue;
    seen.add(url);
    out.push(url);
    if (maxItems && out.length >= maxItems) break;
  }
  return out;
}

function uniqueTargets(targets, maxItems) {
  const seen = new Set();
  const out = [];
  for (const item of targets) {
    const url = String(item?.url || "");
    const kind = String(item?.kind || "url");
    const downloadUrl = String(item?.downloadUrl || "");
    const filename = String(item?.filename || "");
    if (kind === "download") {
      if (!isScannableUrl(downloadUrl || url) && !filename) continue;
    } else if (!isScannableUrl(url)) {
      continue;
    }
    const key = kind === "download" ? `${kind}:${downloadUrl || url || filename}` : url;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(makeTarget(url || downloadUrl || `download:${filename}`, kind, item?.source || "Browser", item));
    if (maxItems && out.length >= maxItems) break;
  }
  return out;
}

async function getRecentTelemetryUrls(limit) {
  if (typeof SentinelUI === "undefined" || typeof SentinelUI.getStats !== "function") return [];
  const stats = await SentinelUI.getStats();
  const history = Array.isArray(stats?.scan_history) ? stats.scan_history : [];
  const urls = history.map((item) => String(item?.url || ""));
  return uniqueUrls(urls, limit);
}

async function getHistoryUrls(limit = 60, lookbackDays = 3) {
  if (typeof chrome === "undefined" || !chrome.history?.search) return [];
  return new Promise((resolve) => {
    const query = { text: "", maxResults: limit };
    if (Number.isFinite(lookbackDays)) {
      query.startTime = Date.now() - lookbackDays * 24 * 60 * 60 * 1000;
    }
    chrome.history.search(query, (items) => {
      const urls = Array.isArray(items) ? items.map((item) => String(item?.url || "")) : [];
      resolve(uniqueUrls(urls, limit));
    });
  });
}

async function getRecentHistoryUrlsByMinutes(limit = 60, minutes = QUICK_SCAN_WINDOW_MINUTES) {
  if (typeof chrome === "undefined" || !chrome.history?.search) return [];
  return new Promise((resolve) => {
    const startTime = Date.now() - Math.max(1, Number(minutes || QUICK_SCAN_WINDOW_MINUTES)) * 60 * 1000;
    chrome.history.search({ text: "", startTime, maxResults: limit }, (items) => {
      const urls = Array.isArray(items) ? items.map((item) => String(item?.url || "")) : [];
      resolve(uniqueUrls(urls, limit));
    });
  });
}

async function getDownloadUrls(limit = 40) {
  if (typeof chrome === "undefined" || !chrome.downloads?.search) return [];
  return new Promise((resolve) => {
    chrome.downloads.search({ limit }, (items) => {
      const urls = (Array.isArray(items) ? items : []).map((item) =>
        String(item?.finalUrl || item?.url || "")
      );
      resolve(uniqueUrls(urls, limit));
    });
  });
}

async function getDownloadTargets(limit = 40) {
  if (typeof chrome === "undefined" || !chrome.downloads?.search) return [];
  return new Promise((resolve) => {
    chrome.downloads.search({ limit }, (items) => {
      const targets = (Array.isArray(items) ? items : []).map((item) => {
        const downloadUrl = String(item?.finalUrl || item?.url || "");
        const filename = String(item?.filename || item?.byExtensionName || item?.suggestedFilename || "");
        return makeTarget(downloadUrl || `download:${filename}`, "download", "Download History", {
          downloadUrl,
          filename,
          downloadId: item?.id,
        });
      });
      resolve(uniqueTargets(targets, limit));
    });
  });
}

async function getRecentDownloadTargetsByMinutes(limit = 40, minutes = QUICK_SCAN_WINDOW_MINUTES) {
  if (typeof chrome === "undefined" || !chrome.downloads?.search) return [];
  return new Promise((resolve) => {
    chrome.downloads.search({ limit: Math.max(limit * 2, 80) }, (items) => {
      const cutoff = Date.now() - Math.max(1, Number(minutes || QUICK_SCAN_WINDOW_MINUTES)) * 60 * 1000;
      const recentItems = (Array.isArray(items) ? items : []).filter((item) => {
        const startedAt = Date.parse(String(item?.startTime || ""));
        return Number.isFinite(startedAt) && startedAt >= cutoff;
      });
      const targets = recentItems.map((item) => {
        const downloadUrl = String(item?.finalUrl || item?.url || "");
        const filename = String(item?.filename || item?.byExtensionName || item?.suggestedFilename || "");
        return makeTarget(downloadUrl || `download:${filename}`, "download", "Recent Download", {
          downloadUrl,
          filename,
          downloadId: item?.id,
        });
      });
      resolve(uniqueTargets(targets, limit));
    });
  });
}

function sendTabMessage(tabId, message) {
  return new Promise((resolve) => {
    if (typeof chrome === "undefined" || !chrome.tabs?.sendMessage || !tabId) {
      resolve(null);
      return;
    }
    chrome.tabs.sendMessage(tabId, message, (response) => {
      if (chrome.runtime?.lastError) {
        resolve(null);
        return;
      }
      resolve(response || null);
    });
  });
}

async function getPageSurfaceTargets(tabs, perTabLimit = 30, totalLimit = 90) {
  const scannableTabs = (Array.isArray(tabs) ? tabs : []).filter((tab) => isScannableUrl(tab?.url));
  const responses = await Promise.all(
    scannableTabs.map((tab) => sendTabMessage(tab.id, { type: "COLLECT_PAGE_SURFACE", limit: perTabLimit }))
  );
  const targets = [];
  responses.forEach((response, index) => {
    if (!response?.ok || !Array.isArray(response.targets)) return;
    const tabUrl = scannableTabs[index]?.url || response.pageUrl || "";
    response.targets.forEach((item) => {
      targets.push(
        makeTarget(item.url, item.kind || "page", item.source || "Page Surface", {
          pageUrl: item.pageUrl || tabUrl,
        })
      );
    });
  });
  return uniqueTargets(targets, totalLimit);
}

async function buildQuickTargets() {
  const [activeTabs, currentWindowTabs, recentHistory, recentDownloads] = await Promise.all([
    getTabs({ active: true, currentWindow: true }),
    getTabs({ currentWindow: true }),
    getRecentHistoryUrlsByMinutes(60, QUICK_SCAN_WINDOW_MINUTES),
    getRecentDownloadTargetsByMinutes(40, QUICK_SCAN_WINDOW_MINUTES),
  ]);
  const pageSurface = await getPageSurfaceTargets(currentWindowTabs, 20, 44);

  const targets = [
    ...activeTabs.map((tab) => makeTarget(tab.url, "url", "Active Tab")),
    ...currentWindowTabs.map((tab) => makeTarget(tab.url, "url", "Recent Open Tab")).slice(0, 16),
    ...pageSurface,
    ...recentHistory.map((url) => makeTarget(url, "history", "Recent History")),
    ...recentDownloads.map((item) => makeTarget(item.url, "download", "Recent Download", item)),
  ];
  return uniqueTargets(targets, QUICK_SCAN_TARGET_LIMIT);
}

async function buildFullTargets() {
  const [activeTabs, allTabs, recentTelemetry, historyUrls, downloadTargets] = await Promise.all([
    getTabs({ active: true, currentWindow: true }),
    getTabs({}),
    getRecentTelemetryUrls(160),
    getHistoryUrls(900, FULL_SCAN_DAYS),
    getDownloadTargets(300),
  ]);
  const pageSurface = await getPageSurfaceTargets(allTabs, 36, 190);

  const targets = [
    ...activeTabs.map((tab) => makeTarget(tab.url, "url", "Active Tab")),
    ...allTabs.map((tab) => makeTarget(tab.url, "url", "All Open Tabs")).slice(0, 160),
    ...pageSurface,
    ...historyUrls.map((url) => makeTarget(url, "history", "Browser History")),
    ...downloadTargets.map((item) => makeTarget(item.url, "download", "Download History", item)),
    ...recentTelemetry.map((url) => makeTarget(url, "url", "Telemetry History")),
  ];
  return uniqueTargets(targets, FULL_SCAN_TARGET_LIMIT);
}

function scanDownloadCandidate(target) {
  return new Promise((resolve, reject) => {
    if (!hasChromeRuntime()) {
      reject(new Error("Extension runtime is unavailable."));
      return;
    }
    chrome.runtime.sendMessage(
      {
        type: "SCAN_DOWNLOAD_CANDIDATE",
        download: {
          id: target.downloadId,
          url: target.downloadUrl || target.url,
          finalUrl: target.downloadUrl || target.url,
          filename: target.filename || "",
        },
      },
      (response) => {
        if (chrome.runtime?.lastError) {
          reject(new Error(chrome.runtime.lastError.message));
          return;
        }
        if (!response?.ok || !response.result) {
          reject(new Error(response?.error || "No download verdict was returned."));
          return;
        }
        resolve(response.result);
      }
    );
  });
}

async function scanTarget(target) {
  if (String(target?.kind || "") === "download") {
    return scanDownloadCandidate(target);
  }
  // STRICT: Skip all non-HTTP URLs — local files, data URIs, etc.
  if (!isHttpUrl(target.url) || isLocalOrInternalUrl(target.url)) {
    return {
      label: "safe",
      confidence: 1.0,
      risk_score: 0,
      warnings: [],
      engine: "Sentinel AI Protocol Filter",
      timestamp: Math.floor(Date.now() / 1000),
    };
  }
  if (hasChromeRuntime()) return backgroundScanUrl(target.url, { deepScan: false, allowBlock: false });
  return postJson("/scan-url", { url: target.url });
}

function targetDisplayName(target) {
  if (target?.kind === "download" && target.filename) return target.filename;
  return target?.url || target?.downloadUrl || "unknown target";
}

async function runUrlBatchScan(mode, targets) {
  if (busy) {
    alert("A scan is already running. Please wait for completion.");
    return;
  }
  if (!Array.isArray(targets) || targets.length === 0) {
    setStatus(`No scannable URLs were found for ${mode}.`);
    setStage("Ready to Scan", "No active scan");
    return;
  }

  busy = true;
  setScanButtonsDisabled(true);
  const session = createSession(mode, targets.length);
  setButtonText(mode === "Quick Scan" ? "quick-scan-btn" : "full-scan-btn", "Scanning...");

  const resultBox = el("url-result");
  if (resultBox) resultBox.innerHTML = "";

  for (const target of targets) {
    if (!isCurrentSession(session)) return;
    const url = String(target?.url || "");
    const kind = String(target?.kind || "url");
    const source = String(target?.source || "Browser");
    const displayName = targetDisplayName(target);
    setStage(`Scanning: ${mode}`, shortTarget(displayName));
    try {
      const result = await scanTarget(target);
      renderResult("url-result", result);
      recordSuccess(session, displayName, kind, result, source);
    } catch (error) {
      recordFailure(session, displayName, error);
      if (resultBox) {
        resultBox.innerHTML = `<div class="text-[#ff4444] text-xs">Error scanning ${shortTarget(displayName, 48)}: ${error.message}</div>`;
      }
    }
    await sleep(80);
  }

  finalizeSession(session);
  restoreButtonText("quick-scan-btn");
  restoreButtonText("full-scan-btn");
}

async function runCustomUrlScan() {
  if (busy) {
    alert("A scan is already running. Please wait for completion.");
    return;
  }
  const input = el("url-input");
  const url = String(input?.value || "").trim();
  if (!url) {
    alert("Please enter a URL.");
    return;
  }

  busy = true;
  setScanButtonsDisabled(true);
  const session = createSession("Custom URL Scan", 1);
  setButtonText("scan-url-btn", "Scanning...");
  setStage("Scanning: Custom URL", shortTarget(url));

  try {
    const result = hasChromeRuntime()
      ? await backgroundScanUrl(url, { deepScan: true, allowBlock: false })
      : await postJson("/scan-url", { url, deep_scan: true });
    renderResult("url-result", result);
    recordSuccess(session, url, "url", result);
  } catch (error) {
    recordFailure(session, url, error);
    const resultBox = el("url-result");
    if (resultBox) {
      resultBox.innerHTML = `<div class="text-[#ff4444] text-xs">Error: ${error.message}. Make sure backend is running.</div>`;
    }
  }

  finalizeSession(session);
  restoreButtonText("scan-url-btn");
}

function beginProgressPulse(startAt = 5, maxAt = 85) {
  let progress = startAt;
  setProgress(progress);
  return setInterval(() => {
    progress = clamp(progress + 3, 0, maxAt);
    setProgress(progress);
  }, 220);
}

async function prefillActiveTabUrl() {
  const input = el("url-input");
  if (!input || input.value) return;
  const tabs = await getTabs({ active: true, currentWindow: true });
  const url = tabs[0]?.url;
  if (isScannableUrl(url)) input.value = url;
}

function bindEvents() {
  const quickButton = el("quick-scan-btn");
  const fullButton = el("full-scan-btn");
  const customUrlButton = el("scan-url-btn");
  const urlInput = el("url-input");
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

  if (textButton) {
    textButton.addEventListener("click", runTextScan);
  }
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

document.addEventListener("DOMContentLoaded", async () => {
  cacheButtonText();
  resetSessionUI();
  bindDetailsModal();
  bindEvents();
  await prefillActiveTabUrl();

  // Weekly notification flow: open scan page and auto-run full scan.
  try {
    const params = new URLSearchParams(window.location.search);
    if (params.get("autoFullScan") === "1") {
      setTimeout(() => {
        const fullButton = el("full-scan-btn");
        if (fullButton && !fullButton.disabled) {
          fullButton.click();
        }
      }, 450);
    }
  } catch {}
});
