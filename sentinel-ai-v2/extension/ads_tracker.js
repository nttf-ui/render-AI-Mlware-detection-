function byId(id) {
  return document.getElementById(id);
}

function n(value) {
  return Number(value || 0);
}

function fmt(value) {
  return n(value).toLocaleString();
}

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

let rangeDays = 7;
let latestStats = {};
let latestSettings = {};
let backendOnline = false;
let extensionRuntimeReady = false;

function storageDayKey(offsetDays = 0) {
  const date = new Date(Date.now() - offsetDays * 24 * 60 * 60 * 1000);
  return date.toISOString().slice(0, 10);
}

function chartSeries(activityDaily, days) {
  const out = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const key = storageDayKey(i);
    const row = activityDaily?.[key] || {};
    out.push({
      day: key.slice(5),
      ads: n(row.ads),
      trackers: n(row.trackers),
    });
  }
  return out;
}

function resizeCanvas(canvas, heightPx) {
  if (!canvas) return null;
  const dpr = window.devicePixelRatio || 1;
  const width = Math.max(320, Math.floor(canvas.clientWidth || canvas.width));
  const height = heightPx;
  canvas.width = Math.floor(width * dpr);
  canvas.height = Math.floor(height * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, width, height };
}

function drawActivityChart(canvas, points) {
  const pack = resizeCanvas(canvas, 260);
  if (!pack) return;
  const { ctx, width, height } = pack;
  const margin = { top: 14, right: 12, bottom: 26, left: 30 };
  const innerW = width - margin.left - margin.right;
  const innerH = height - margin.top - margin.bottom;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#0f131c";
  ctx.fillRect(0, 0, width, height);

  ctx.strokeStyle = "rgba(165,231,255,0.12)";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i += 1) {
    const y = margin.top + (innerH * i) / 4;
    ctx.beginPath();
    ctx.moveTo(margin.left, y);
    ctx.lineTo(width - margin.right, y);
    ctx.stroke();
  }

  const maxVal = Math.max(
    2,
    ...points.map((point) => point.ads),
    ...points.map((point) => point.trackers)
  );

  function toPoint(index, value) {
    const x = margin.left + (innerW * index) / Math.max(points.length - 1, 1);
    const y = margin.top + innerH - (value / maxVal) * innerH;
    return { x, y };
  }

  function drawSeries(values, strokeColor, fillColor) {
    if (!values.length) return;
    ctx.beginPath();
    values.forEach((value, index) => {
      const p = toPoint(index, value);
      if (index === 0) ctx.moveTo(p.x, p.y);
      else ctx.lineTo(p.x, p.y);
    });
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2;
    ctx.stroke();

    if (fillColor) {
      ctx.lineTo(margin.left + innerW, margin.top + innerH);
      ctx.lineTo(margin.left, margin.top + innerH);
      ctx.closePath();
      ctx.fillStyle = fillColor;
      ctx.fill();
    }
  }

  drawSeries(
    points.map((point) => point.ads),
    "#00d2ff",
    "rgba(0,210,255,0.10)"
  );
  drawSeries(
    points.map((point) => point.trackers),
    "#ffa500",
    null
  );

  ctx.fillStyle = "#859399";
  ctx.font = "10px Inter, sans-serif";
  ctx.fillText("0", 12, margin.top + innerH);
  ctx.fillText(String(maxVal), 2, margin.top + 8);

  points.forEach((point, index) => {
    const p = toPoint(index, 0);
    ctx.fillText(point.day, p.x - 12, height - 8);
  });
}

function computePrivacyScore(stats, settings) {
  const adsBlocked = n(stats.ads_blocked_total || stats.ads_trackers_blocked);
  const trackersBlocked = n(stats.trackers_blocked_total);
  let score = 35;

  if (settings.ad_block_enabled !== false) score += 25;
  if (settings.tracker_block_enabled !== false) score += 18;
  if (settings.popup_block_enabled !== false) score += 7;
  if (settings.youtube_strict_blocking !== false) score += 7;

  const blockSignals = adsBlocked + trackersBlocked;
  score += Math.min(20, Math.log10(blockSignals + 1) * 10);
  score = clamp(Math.round(score), 5, 100);

  let label = "Critical";
  let color = "#ff4444";
  if (score >= 85) {
    label = "Optimal";
    color = "#39ff14";
  } else if (score >= 70) {
    label = "Guarded";
    color = "#a5e7ff";
  } else if (score >= 55) {
    label = "Warning";
    color = "#ffa500";
  }
  return { score, label, color };
}

function renderKpis(stats, settings) {
  const adsBlocked = n(stats.ads_blocked_total || stats.ads_trackers_blocked);
  const trackersBlocked = n(stats.trackers_blocked_total);
  const dataSaved = n(stats.ad_data_saved_mb);

  byId("metric-ads-blocked").textContent = fmt(adsBlocked);
  byId("metric-trackers-blocked").textContent = fmt(trackersBlocked);
  byId("metric-data-saved").textContent = `${dataSaved.toFixed(1)} MB`;

  const privacy = computePrivacyScore(stats, settings);
  byId("metric-privacy-score").textContent = `${privacy.score}%`;
  byId("metric-privacy-label").textContent = privacy.label;
  byId("metric-privacy-score").style.color = privacy.color;
  byId("metric-privacy-bar").style.width = `${privacy.score}%`;
  byId("metric-privacy-bar").style.background = privacy.color;
}

function setRuntimeStatus({ runtimeReady, backendReady }) {
  extensionRuntimeReady = !!runtimeReady;
  backendOnline = !!backendReady;

  const box = byId("ads-runtime-status");
  const icon = byId("ads-runtime-icon");
  const title = byId("ads-runtime-title");
  const copy = byId("ads-runtime-copy");
  const pill = byId("ads-runtime-pill");
  const scanButton = byId("run-ad-scan-btn");

  if (!runtimeReady) {
    if (box) box.style.borderColor = "rgba(255,68,68,0.35)";
    if (icon) {
      icon.textContent = "extension_off";
      icon.style.color = "#ffb4ab";
    }
    if (title) title.textContent = "Extension runtime is not loaded";
    if (copy) copy.textContent = "Open this page from the installed extension. Plain browser file mode cannot block ads or collect telemetry.";
    if (pill) {
      pill.textContent = "Inactive";
      pill.style.color = "#ffb4ab";
    }
    if (scanButton) {
      scanButton.disabled = true;
      scanButton.textContent = "Extension Required";
      scanButton.classList.add("opacity-50", "cursor-not-allowed");
    }
    return;
  }

  if (!backendReady) {
    if (box) box.style.borderColor = "rgba(255,165,0,0.35)";
    if (icon) {
      icon.textContent = "shield";
      icon.style.color = "#ffa500";
    }
    if (title) title.textContent = "Network ad blocker active, backend offline";
    if (copy) copy.textContent = "YouTube and website ad blocking runs inside the extension. AI URL scans need the FastAPI backend at 127.0.0.1:8000.";
    if (pill) {
      pill.textContent = "Partial";
      pill.style.color = "#ffa500";
    }
    if (scanButton) {
      scanButton.disabled = true;
      scanButton.textContent = "Backend Offline";
      scanButton.classList.add("opacity-50", "cursor-not-allowed");
    }
    return;
  }

  if (box) box.style.borderColor = "rgba(57,255,20,0.22)";
  if (icon) {
    icon.textContent = "verified_user";
    icon.style.color = "#39ff14";
  }
  if (title) title.textContent = "Full protection online";
  if (copy) copy.textContent = "Extension ad blocker, tracker shield, YouTube strict mode, and backend AI scans are available.";
  if (pill) {
    pill.textContent = "Ready";
    pill.style.color = "#39ff14";
  }
  if (scanButton) {
    scanButton.disabled = false;
    scanButton.textContent = "Run Ad Scan";
    scanButton.classList.remove("opacity-50", "cursor-not-allowed");
  }
}

function applyControlStatus(settings) {
  byId("control-ad-block").checked = settings.ad_block_enabled !== false;
  byId("control-tracker-block").checked = settings.tracker_block_enabled !== false;
  byId("control-popup-block").checked = settings.popup_block_enabled !== false;
  byId("control-youtube-strict").checked = settings.youtube_strict_blocking !== false;
}

function esc(value) {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function formatBlockedTime(ts) {
  if (!ts) return "-";
  return new Date(Number(ts) * 1000).toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function renderRecentBlocks(stats) {
  const tbody = byId("recent-blocks-body");
  const empty = byId("recent-blocks-empty");
  if (!tbody) return;

  const rows = (stats.ad_block_log || []).slice(0, 40);
  if (empty) empty.style.display = rows.length ? "none" : "block";
  tbody.innerHTML = rows
    .map((item) => {
      const kind = item.kind === "tracker" ? "Tracker" : "Ad";
      const color = item.kind === "tracker" ? "text-[#ffa500]" : "text-[#00d2ff]";
      return `<tr class="border-t border-white/5 hover:bg-white/[0.03]">
        <td class="px-4 py-3 text-[11px] font-bold ${color} uppercase">${kind}</td>
        <td class="px-4 py-3 text-xs font-mono text-[#dfe2ef]">${esc(item.domain || "unknown")}</td>
        <td class="px-4 py-3 text-[11px] text-[#859399]">${esc(item.resourceType || "other")}</td>
        <td class="px-4 py-3 text-[11px] text-[#859399]">${esc(item.source || "network")}</td>
        <td class="px-4 py-3 text-[11px] text-[#859399] text-right">${formatBlockedTime(item.timestamp)}</td>
      </tr>`;
    })
    .join("");
}

function setRangeActive(days) {
  rangeDays = days;
  const button7 = byId("ads-range-7d");
  const button30 = byId("ads-range-30d");

  if (button7) {
    button7.className = `px-3 py-1 rounded-md text-[10px] font-bold ${
      days === 7 ? "bg-[#31353f] text-[#dfe2ef]" : "text-[#859399] hover:bg-[#31353f]"
    }`;
  }
  if (button30) {
    button30.className = `px-3 py-1 rounded-md text-[10px] font-bold ${
      days === 30 ? "bg-[#31353f] text-[#dfe2ef]" : "text-[#859399] hover:bg-[#31353f]"
    }`;
  }

  drawActivityChart(
    byId("ads-activity-chart"),
    chartSeries(latestStats.activity_daily || {}, rangeDays)
  );
}

function updateSetting(key, value) {
  if (typeof chrome === "undefined" || !chrome.runtime?.sendMessage) return;
  chrome.runtime.sendMessage({ type: "UPDATE_SETTINGS", updates: { [key]: !!value } }, () => {
    byId("controls-status").textContent = "Controls synced.";
  });
}

function bindControls() {
  const controls = [
    ["control-ad-block", "ad_block_enabled"],
    ["control-tracker-block", "tracker_block_enabled"],
    ["control-popup-block", "popup_block_enabled"],
    ["control-youtube-strict", "youtube_strict_blocking"],
  ];
  controls.forEach(([id, key]) => {
    const input = byId(id);
    if (!input) return;
    input.onchange = () => {
      byId("controls-status").textContent = "Updating controls...";
      updateSetting(key, input.checked);
    };
  });
}

function renderAll(stats, settings) {
  latestStats = stats || {};
  latestSettings = settings || {};
  renderKpis(latestStats, latestSettings);
  renderRecentBlocks(latestStats);
  applyControlStatus(latestSettings);
  setRangeActive(rangeDays);
}

async function refresh() {
  const [stats, settings] = await Promise.all([SentinelUI.getStats(), SentinelUI.getSettings()]);
  renderAll(stats || {}, settings || {});
}

function bindRangeButtons() {
  byId("ads-range-7d")?.addEventListener("click", () => setRangeActive(7));
  byId("ads-range-30d")?.addEventListener("click", () => setRangeActive(30));
}

function bindRunAdScan() {
  const button = byId("run-ad-scan-btn");
  const status = byId("ad-scan-status");
  if (!button) return;
  button.addEventListener("click", () => {
    if (!backendOnline) {
      status.textContent = "Backend offline. Start FastAPI to run AI URL scans; ad blocking still runs in the extension.";
      return;
    }
    if (typeof chrome === "undefined" || !chrome.tabs?.query || !chrome.runtime?.sendMessage) {
      status.textContent = "Run Ad Scan requires loaded extension mode.";
      return;
    }
    button.disabled = true;
    button.textContent = "Scanning...";
    status.textContent = "Scanning active URL with AI model...";

    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const url = tabs?.[0]?.url;
      if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
        status.textContent = "No scannable active URL found.";
        button.textContent = "Run Ad Scan";
        button.disabled = false;
        return;
      }

      chrome.runtime.sendMessage({ type: "SCAN_URL", url }, (resp) => {
        button.textContent = "Run Ad Scan";
        button.disabled = false;
        if (!resp?.ok || !resp?.result) {
          status.textContent = "Scan failed. Verify backend connection.";
          return;
        }
        const result = resp.result;
        status.textContent = `Scan complete: ${String(result.label).toUpperCase()} · Risk ${n(
          result.risk_score
        ).toFixed(1)}/100`;
      });
    });
  });
}

function renderFilterRuleStatus() {
  const status = byId("ad-scan-status");
  if (!status?.parentElement) return;
  const note = document.createElement("p");
  note.className = "text-[10px] text-[#859399] mt-2";
  note.textContent = "The shield uses built-in network rules plus page-level YouTube suppression. Reload the extension after code changes.";
  status.parentElement.appendChild(note);
}

document.addEventListener("DOMContentLoaded", async () => {
  const hasRuntime = typeof chrome !== "undefined" && !!chrome.runtime?.sendMessage;
  const backendReady = SentinelUI?.pingBackend ? await SentinelUI.pingBackend() : false;
  setRuntimeStatus({ runtimeReady: hasRuntime, backendReady });
  window.addEventListener("sentinel-backend-status", (event) => {
    setRuntimeStatus({ runtimeReady: hasRuntime, backendReady: event.detail?.online === true });
  });

  bindRangeButtons();
  bindControls();
  bindRunAdScan();
  renderFilterRuleStatus();
  await refresh();

  setInterval(refresh, 5000);
  window.addEventListener("resize", () =>
    drawActivityChart(
      byId("ads-activity-chart"),
      chartSeries(latestStats.activity_daily || {}, rangeDays)
    )
  );

  if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      if (
        changes.ads_trackers_blocked ||
        changes.ads_blocked_total ||
        changes.trackers_blocked_total ||
        changes.ad_data_saved_mb ||
        changes.activity_daily ||
        changes.ad_block_enabled ||
        changes.tracker_block_enabled ||
        changes.popup_block_enabled ||
        changes.youtube_strict_blocking
      ) {
        refresh();
      }
    });
  }
});
