/**
 * Sentinel AI - Download Protection Page
 * Real-time file scan UI + counters + history + quarantine.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const el = (id) => document.getElementById(id);
  const esc = (t) => String(t || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

  const COLOR = { safe: "#39ff14", suspicious: "#ffa500", phishing: "#ff6b35", malware: "#ff4444" };
  const ICON = { safe: "verified", suspicious: "warning", phishing: "phishing", malware: "gpp_bad" };
  const DL_EXTS = /\.(exe|dll|msi|zip|rar|7z|tar|gz|bat|cmd|ps1|vbs|js|jar|apk|scr|iso|dmg|pkg|docm|xlsm|pptm|hta|cab|deb|rpm|appimage|cpl|com|pif|wsf|reg)$/i;

  const pageParams = new URLSearchParams(window.location.search);
  const settings = await SentinelUI.getSettings();
  let stats = await SentinelUI.getStats();
  let allHistory = Array.isArray(stats.scan_history) ? stats.scan_history : [];

  function isDownloadHistoryItem(item) {
    const url = String(item?.url || item?.target || "");
    return url.startsWith("download:") || DL_EXTS.test(url);
  }

  function verdictAction(label) {
    const normalized = String(label || "").toLowerCase();
    if (normalized === "malware" || normalized === "phishing") return "blocked";
    if (normalized === "safe") return "allowed";
    return "review";
  }

  function renderKpis() {
    const downloads = allHistory.filter(isDownloadHistoryItem);
    const blocked = downloads.filter((i) => i.label === "malware" || i.label === "phishing").length;
    const suspicious = downloads.filter((i) => i.label === "suspicious").length;
    const safe = downloads.filter((i) => i.label === "safe").length;
    if (el("stat-total")) el("stat-total").textContent = String(downloads.length);
    if (el("stat-blocked")) el("stat-blocked").textContent = String(blocked);
    if (el("stat-suspicious")) el("stat-suspicious").textContent = String(suspicious);
    if (el("stat-safe")) el("stat-safe").textContent = String(safe);
  }

  async function refreshStatsAndUi() {
    stats = await SentinelUI.getStats();
    allHistory = Array.isArray(stats.scan_history) ? stats.scan_history : [];
    renderKpis();
    await renderDownloadHistory();
  }

  function toEpochSec(value) {
    if (typeof value === "number") return value > 1e12 ? Math.floor(value / 1000) : Math.floor(value);
    if (typeof value === "string") {
      const n = Number(value);
      if (!Number.isNaN(n) && n > 0) return n > 1e12 ? Math.floor(n / 1000) : Math.floor(n);
      const parsed = Date.parse(value);
      if (!Number.isNaN(parsed)) return Math.floor(parsed / 1000);
    }
    return Math.floor(Date.now() / 1000);
  }

  function formatSize(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    return `${(bytes / Math.pow(1024, i)).toFixed(1)} ${units[i]}`;
  }

  function getExtension(name) {
    const m = String(name || "").match(/\.([a-zA-Z0-9]+)$/);
    return m ? m[1].toUpperCase() : "Unknown";
  }

  function getFileIcon(name) {
    const ext = String(name || "").split(".").pop().toLowerCase();
    const map = {
      exe: "terminal", msi: "terminal", bat: "terminal", cmd: "terminal", ps1: "terminal",
      zip: "inventory_2", rar: "inventory_2", "7z": "inventory_2", tar: "inventory_2", gz: "inventory_2",
      pdf: "description", doc: "description", docx: "description", xls: "description", xlsx: "description",
      apk: "android", dmg: "laptop_mac", iso: "album", js: "code", py: "code", jar: "code", vbs: "code",
      jpg: "image", png: "image", gif: "image", svg: "image",
    };
    return map[ext] || "draft";
  }

  function showError(msg) {
    const err = el("scan-error");
    if (!err) return;
    err.textContent = String(msg || "Unknown error");
    err.classList.remove("hidden");
  }

  function renderToggle(toggle) {
    const dot = toggle.querySelector(".toggle-dot");
    if (toggle.dataset.on === "1") {
      toggle.classList.remove("bg-[#31353f]");
      toggle.classList.add("bg-[#39ff14]/20");
      if (dot) {
        dot.classList.remove("left-1", "bg-[#859399]");
        dot.classList.add("right-1", "bg-[#39ff14]");
      }
    } else {
      toggle.classList.remove("bg-[#39ff14]/20");
      toggle.classList.add("bg-[#31353f]");
      if (dot) {
        dot.classList.remove("right-1", "bg-[#39ff14]");
        dot.classList.add("left-1", "bg-[#859399]");
      }
    }
  }

  function setupToggle(id, initialState, storageMap = null) {
    const toggle = el(id);
    if (!toggle) return;
    toggle.dataset.on = initialState ? "1" : "0";
    renderToggle(toggle);
    toggle.addEventListener("click", async () => {
      toggle.dataset.on = toggle.dataset.on === "1" ? "0" : "1";
      renderToggle(toggle);
      if (!storageMap) return;
      const enabled = toggle.dataset.on === "1";
      const updates = {};
      Object.keys(storageMap).forEach((k) => { updates[k] = enabled; });
      if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
        chrome.runtime.sendMessage({ type: "UPDATE_SETTINGS", updates }, () => {});
      }
    });
  }

  setupToggle("toggle-autoscan", settings.download_protection !== false, { download_protection: true });
  setupToggle("toggle-hold-safe", settings.download_pause_until_safe !== false, { download_pause_until_safe: true });
  setupToggle(
    "toggle-block-dangerous",
    settings.block_threats !== false && settings.block_suspicious !== false,
    { block_threats: true, block_suspicious: true }
  );
  setupToggle("toggle-quarantine", true);

  const historyBody = el("download-history-body");
  async function renderDownloadHistory() {
    if (!historyBody) return;
    let serverDownloads = [];
    try {
      const [fileData, downloadData] = await Promise.all([
        SENTINEL_API.getScanHistory(1, 80, { scan_type: "file" }),
        SENTINEL_API.getScanHistory(1, 80, { scan_type: "download" }),
      ]);
      serverDownloads = [...(downloadData.scans || []), ...(fileData.scans || [])]
        .sort((a, b) => toEpochSec(b.created_at || b.timestamp) - toEpochSec(a.created_at || a.timestamp));
    } catch {}

    const localDownloads = allHistory.filter(isDownloadHistoryItem);
    const displayItems = serverDownloads.length ? serverDownloads : localDownloads;

    if (!displayItems.length) {
      historyBody.innerHTML = '<tr><td colspan="5" class="text-center py-8 text-[#859399] text-sm">No download scans yet. Files will appear here when scanned.</td></tr>';
      return;
    }

    historyBody.innerHTML = displayItems.slice(0, 40).map((item) => {
      const label = String(item.label || "unknown").toLowerCase();
      const risk = Number(item.risk_score || item.risk || 0);
      const ts = new Date(toEpochSec(item.created_at || item.timestamp) * 1000).toLocaleString();
      const target = item.target || item.url || "-";
      const fname = String(target).startsWith("download:") ? String(target).slice(9) : (String(target).split("/").pop() || target);
      const color = COLOR[label] || "#ffa500";
      const icon = getFileIcon(fname);
      return `
        <tr class="hover:bg-[#1f2430] transition-colors">
          <td class="px-6 py-3 flex items-center gap-3">
            <span class="material-symbols-outlined text-[#859399] text-base">${icon}</span>
            <span class="text-xs font-medium truncate max-w-[220px]" title="${esc(target)}">${esc(String(fname).slice(0, 40))}</span>
          </td>
          <td class="px-6 py-3">
            <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-bold uppercase" style="background:${color}15;color:${color};">
              <span class="w-1 h-1 rounded-full" style="background:${color}"></span>${esc(label)}
            </span>
          </td>
          <td class="px-6 py-3 text-xs font-mono" style="color:${color}">${risk.toFixed(1)}/100</td>
          <td class="px-6 py-3 text-[11px] text-[#859399]">${esc(ts)}</td>
          <td class="px-6 py-3 text-right">
            <div class="inline-flex items-center gap-2">
              <span class="text-[10px] px-2 py-1 rounded-full font-bold uppercase tracking-wider ${verdictAction(label) === "blocked" ? "bg-red-500/15 text-red-400" : verdictAction(label) === "allowed" ? "bg-[#39ff14]/15 text-[#39ff14]" : "bg-[#ffa500]/15 text-[#ffa500]"}">
                ${verdictAction(label)}
              </span>
              <button class="copy-target-btn text-[#859399] hover:text-[#00d2ff] transition-colors" data-copy="${esc(target)}" title="Copy source">
                <span class="material-symbols-outlined text-sm">content_copy</span>
              </button>
            </div>
          </td>
        </tr>`;
    }).join("");

    historyBody.querySelectorAll(".copy-target-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const text = btn.getAttribute("data-copy") || "";
        try { await navigator.clipboard.writeText(text); } catch {}
      });
    });
  }

  const quarBody = el("quarantine-body");
  async function renderQuarantine() {
    if (!quarBody) return;
    try {
      const quarData = await SENTINEL_API.getQuarantine();
      const items = quarData.quarantine || [];
      if (!items.length) {
        quarBody.innerHTML = '<tr><td colspan="4" class="text-center py-6 text-[#859399] text-sm">No quarantined files.</td></tr>';
        return;
      }
      quarBody.innerHTML = items.map((q) => `
        <tr class="hover:bg-[#1f2430] transition-colors">
          <td class="px-4 py-2.5 text-xs font-medium truncate max-w-[200px]">${esc(q.original_filename)}</td>
          <td class="px-4 py-2.5 text-[11px] text-[#859399]">${formatSize(q.file_size)}</td>
          <td class="px-4 py-2.5 text-[11px] text-[#859399]">${new Date(toEpochSec(q.created_at) * 1000).toLocaleDateString()}</td>
          <td class="px-4 py-2.5 text-right">
            <button class="text-[10px] px-2 py-1 rounded bg-red-500/10 text-red-400 hover:bg-red-500/20 transition" onclick="deleteQuarantine(${q.id}, this)">Delete</button>
          </td>
        </tr>`).join("");
    } catch {
      quarBody.innerHTML = '<tr><td colspan="4" class="text-center py-6 text-[#859399] text-xs">Backend offline - quarantine unavailable</td></tr>';
    }
  }

  const dropZone = el("drop-zone");
  const fileInput = el("file-input");
  const scanFileBtn = el("scan-file-btn");
  let scanInProgress = false;
  let lastFingerprint = "";

  function fp(file) {
    return [file?.name || "", file?.size || 0, file?.lastModified || 0].join("|");
  }

  async function startFileScan(file) {
    if (!file || scanInProgress) return;
    scanInProgress = true;
    const resultPanel = el("scan-result-panel");
    const progressBar = el("scan-progress");
    const statusText = el("scan-status");
    if (!resultPanel) { scanInProgress = false; return; }

    resultPanel.classList.remove("hidden");
    if (progressBar) { progressBar.style.width = "0%"; progressBar.classList.remove("hidden"); }
    if (statusText) statusText.textContent = "Initializing scan engine...";
    if (el("result-filename")) el("result-filename").textContent = file.name;
    if (el("result-filesize")) el("result-filesize").textContent = formatSize(file.size);
    if (el("result-filetype")) el("result-filetype").textContent = file.type || getExtension(file.name);

    let progress = 0;
    const steps = [
      { pct: 15, msg: "Computing file hash (SHA-256)..." },
      { pct: 30, msg: "Analyzing file structure & entropy..." },
      { pct: 45, msg: "Checking YARA rules & signatures..." },
      { pct: 60, msg: "Scanning with heuristic engine..." },
      { pct: 75, msg: "Querying VirusTotal & MalwareBazaar..." },
      { pct: 90, msg: "Aggregating threat intelligence..." },
    ];
    const timer = setInterval(() => {
      if (progress >= steps.length) return;
      const s = steps[progress++];
      if (progressBar) progressBar.style.width = `${s.pct}%`;
      if (statusText) statusText.textContent = s.msg;
    }, 500);

    try {
      const result = await SENTINEL_API.scanFile(file);
      clearInterval(timer);
      if (progressBar) progressBar.style.width = "100%";
      if (statusText) statusText.textContent = "Scan complete!";

      try {
        await SENTINEL_API.recordScan({
          scan_type: "file",
          target: `download:${file.name}`,
          label: result.label,
          risk_score: result.risk_score || 0,
          confidence: result.confidence || 0,
          engine: result.engine || "Sentinel AI",
          warnings: result.warnings || [],
          source: "manual-upload",
        });
      } catch {}

      if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
        chrome.runtime.sendMessage({
          type: "RECORD_SCAN_RESULT",
          payload: {
            kind: "download",
            url: `download:${file.name}`,
            label: result.label || "safe",
            risk_score: Number(result.risk_score || 0),
            timestamp: Number(result.timestamp || Math.floor(Date.now() / 1000)),
          },
        }, () => {});
      }

      renderScanResult(result, file);
      await refreshStatsAndUi();
    } catch (err) {
      clearInterval(timer);
      if (progressBar) progressBar.style.width = "100%";
      if (statusText) statusText.textContent = `Scan failed: ${err?.message || "Unknown error"}`;
      showError(err?.message || "Scan failed.");
    } finally {
      scanInProgress = false;
    }
  }

  function renderScanResult(result, file) {
    const label = String(result.label || "unknown").toLowerCase();
    const color = COLOR[label] || "#ffa500";
    const icon = ICON[label] || "help";
    const risk = Number(result.risk_score || 0);
    const confidence = Math.round(Number(result.confidence || 0) * 100);
    const warnings = Array.isArray(result.warnings) ? result.warnings : [];
    const details = result.details || {};

    if (el("result-verdict")) {
      el("result-verdict").textContent = label.toUpperCase();
      el("result-verdict").style.color = color;
    }
    if (el("result-icon")) {
      el("result-icon").textContent = icon;
      el("result-icon").style.color = color;
    }
    if (el("result-risk")) el("result-risk").textContent = risk.toFixed(1);
    if (el("result-engine")) el("result-engine").textContent = result.engine || "Sentinel AI Multi-Layer Engine";

    if (el("risk-bar-fill")) {
      el("risk-bar-fill").style.width = `${risk}%`;
      el("risk-bar-fill").style.background = color;
    }
    const ring = el("confidence-ring");
    if (ring) {
      const circumference = 2 * Math.PI * 40;
      const offset = circumference - (confidence / 100) * circumference;
      ring.style.strokeDasharray = String(circumference);
      ring.style.strokeDashoffset = String(offset);
      ring.style.stroke = color;
    }
    if (el("confidence-text")) el("confidence-text").textContent = `${confidence}%`;
    if (el("result-hash") && details.sha256) el("result-hash").textContent = details.sha256;

    const warningsList = el("warnings-list");
    if (warningsList) {
      warningsList.innerHTML = warnings.length
        ? warnings.map((w) => `<li class="flex items-start gap-2 text-xs text-[#dfe2ef]/80 py-1"><span class="material-symbols-outlined text-sm" style="color:${color}">warning</span><span>${esc(w)}</span></li>`).join("")
        : '<li class="text-xs text-[#39ff14]/70">No warnings - file appears clean.</li>';
    }

    const detailsGrid = el("details-grid");
    if (detailsGrid) {
      const items = [];
      if (details.entropy !== undefined) items.push(["Entropy", Number(details.entropy).toFixed(2)]);
      if (details.is_pe) items.push(["PE Executable", "Yes"]);
      if (details.has_packer) items.push(["Packed/Obfuscated", "Yes"]);
      if (details.macro_detected) items.push(["Office Macros", "Detected"]);
      if (details.suspicious_strings > 0) items.push(["Suspicious Strings", details.suspicious_strings]);
      detailsGrid.innerHTML = items.length
        ? items.map(([k, v]) => `<div class="flex justify-between py-1.5 border-b border-white/5"><span class="text-[11px] text-[#859399]">${esc(k)}</span><span class="text-[11px] font-semibold text-[#dfe2ef]">${esc(String(v))}</span></div>`).join("")
        : '<p class="text-xs text-[#859399]">No detailed indicators.</p>';
    }

    const qBtn = el("quarantine-btn");
    if (qBtn && label !== "safe") {
      qBtn.classList.remove("hidden");
      qBtn.onclick = async () => {
        qBtn.textContent = "Quarantining...";
        qBtn.disabled = true;
        try {
          await SENTINEL_API.quarantineFile(file);
          qBtn.textContent = "Quarantined";
        } catch {
          qBtn.textContent = "Quarantine Failed";
          qBtn.disabled = false;
        }
      };
    }

    const fbBtn = el("feedback-btn");
    if (fbBtn) {
      fbBtn.classList.remove("hidden");
      fbBtn.onclick = async () => {
        const correct = prompt("Correct label? (safe/suspicious/malware/phishing)", label === "safe" ? "suspicious" : "safe");
        if (!correct) return;
        try {
          await SENTINEL_API.submitFeedback("file", file.name, label, correct.trim(), "Download protection feedback");
          fbBtn.textContent = "Feedback Sent";
          fbBtn.disabled = true;
        } catch (e) {
          alert(`Feedback failed: ${e.message}`);
        }
      };
    }
  }

  if (dropZone) {
    dropZone.addEventListener("dragover", (e) => { e.preventDefault(); dropZone.classList.add("border-[#00d2ff]", "bg-[#00d2ff]/5"); });
    dropZone.addEventListener("dragleave", () => dropZone.classList.remove("border-[#00d2ff]", "bg-[#00d2ff]/5"));
    dropZone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropZone.classList.remove("border-[#00d2ff]", "bg-[#00d2ff]/5");
      if (e.dataTransfer.files?.length) startFileScan(e.dataTransfer.files[0]);
    });
    dropZone.addEventListener("click", () => fileInput?.click());
  }

  if (fileInput) {
    fileInput.addEventListener("change", () => {
      const selected = fileInput.files?.[0];
      if (!selected) return;
      const cur = fp(selected);
      if (scanInProgress && cur === lastFingerprint) return;
      lastFingerprint = cur;
      startFileScan(selected);
      fileInput.value = "";
    });
  }

  if (scanFileBtn) {
    scanFileBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      fileInput?.click();
    });
  }

  if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener(async (changes, area) => {
      if (area !== "local") return;
      if (!changes.scan_history && !changes.total_scans && !changes.last_scan) return;
      await refreshStatsAndUi();
    });
  }

  if (pageParams.get("view") === "quarantine") {
    document.querySelector("h3.text-\\[11px\\].font-bold.text-\\[\\#ff4444\\]")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  const filenameFromParam = (pageParams.get("file") || "").trim();
  if (filenameFromParam && el("scan-status")) {
    el("scan-status").textContent = `Showing details for: ${filenameFromParam}`;
  }

  renderKpis();
  await renderDownloadHistory();
  await renderQuarantine();
});

// Global function for quarantine delete buttons
async function deleteQuarantine(id, btn) {
  if (!confirm("Permanently delete this quarantined file?")) return;
  btn.textContent = "...";
  try {
    await SENTINEL_API.deleteQuarantine(id);
    btn.closest("tr")?.remove();
  } catch (e) {
    alert(`Delete failed: ${e.message}`);
  }
}
