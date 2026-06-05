function byId(id) {
  return document.getElementById(id);
}

function n(value) {
  return Number(value || 0);
}

function fmt(value) {
  return n(value).toLocaleString();
}

function esc(text) {
  return String(text || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function resizeCanvas(canvas, height) {
  if (!canvas) return null;
  const dpr = window.devicePixelRatio || 1;
  const w = Math.max(320, Math.floor(canvas.clientWidth || canvas.width));
  const h = height;
  canvas.width = Math.floor(w * dpr);
  canvas.height = Math.floor(h * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, width: w, height: h };
}

function bucket24h(scanHistory) {
  const points = Array.from({ length: 24 }, () => ({ normal: 0, threat: 0 }));
  const nowSec = Math.floor(Date.now() / 1000);
  for (const item of scanHistory || []) {
    const ts = n(item.timestamp);
    const ageHours = Math.floor((nowSec - ts) / 3600);
    if (ageHours < 0 || ageHours >= 24) continue;
    const idx = 23 - ageHours;
    if (item.label === "safe") points[idx].normal += 1;
    else points[idx].threat += 1;
  }
  return points;
}

function bucket7d(activityDaily, field) {
  const out = [];
  for (let i = 6; i >= 0; i -= 1) {
    const d = new Date(Date.now() - i * 24 * 60 * 60 * 1000);
    const key = d.toISOString().slice(0, 10);
    out.push(n(activityDaily?.[key]?.[field]));
  }
  return out;
}

function drawLineChart(canvas, normalData, threatData) {
  const pack = resizeCanvas(canvas, 260);
  if (!pack) return;
  const { ctx, width, height } = pack;
  const m = { l: 28, r: 10, t: 10, b: 22 };
  const innerW = width - m.l - m.r;
  const innerH = height - m.t - m.b;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#0f131c";
  ctx.fillRect(0, 0, width, height);

  ctx.strokeStyle = "rgba(165,231,255,0.12)";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i += 1) {
    const y = m.t + (innerH * i) / 4;
    ctx.beginPath();
    ctx.moveTo(m.l, y);
    ctx.lineTo(width - m.r, y);
    ctx.stroke();
  }

  const all = normalData.concat(threatData);
  const maxVal = Math.max(3, ...all);

  function toPoint(idx, val) {
    const x = m.l + (innerW * idx) / (normalData.length - 1 || 1);
    const y = m.t + innerH - (val / maxVal) * innerH;
    return { x, y };
  }

  function drawSeries(data, stroke, fill) {
    if (!data.length) return;
    ctx.beginPath();
    data.forEach((v, i) => {
      const p = toPoint(i, v);
      if (i === 0) ctx.moveTo(p.x, p.y);
      else ctx.lineTo(p.x, p.y);
    });
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2;
    ctx.stroke();

    if (fill) {
      ctx.lineTo(m.l + innerW, m.t + innerH);
      ctx.lineTo(m.l, m.t + innerH);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    }
  }

  drawSeries(normalData, "#00d2ff", "rgba(0,210,255,0.09)");
  drawSeries(threatData, "#ff4444", null);

  ctx.fillStyle = "#859399";
  ctx.font = "10px Inter, sans-serif";
  ctx.fillText(String(maxVal), 2, m.t + 8);
  ctx.fillText("0", 12, m.t + innerH);
}

function drawBars(canvas, data, color) {
  const pack = resizeCanvas(canvas, 74);
  if (!pack) return;
  const { ctx, width, height } = pack;
  ctx.clearRect(0, 0, width, height);
  const m = { l: 4, r: 4, t: 4, b: 8 };
  const innerW = width - m.l - m.r;
  const innerH = height - m.t - m.b;
  const maxVal = Math.max(1, ...data);
  const gap = 6;
  const barW = (innerW - gap * (data.length - 1)) / data.length;

  data.forEach((v, i) => {
    const h = Math.max(2, (v / maxVal) * innerH);
    const x = m.l + i * (barW + gap);
    const y = m.t + innerH - h;
    ctx.fillStyle = "rgba(133,147,153,0.2)";
    ctx.fillRect(x, m.t, barW, innerH);
    ctx.fillStyle = color;
    ctx.fillRect(x, y, barW, h);
  });
}

function computeNetworkScore(stats) {
  const totalRaw = n(stats.total_scans);
  if (totalRaw <= 0) {
    return { score: 100, label: "Monitoring", color: "#a5e7ff" };
  }

  const total = Math.max(1, totalRaw);
  const safe = n(stats.safe_traffic_count);
  const suspiciousSignals = n(stats.suspicious_events || stats.suspicious_urls);
  const malwareSignals = n(stats.malware_detected);
  const phishingSignals = n(stats.phishing_attempts);
  const threatSignals = suspiciousSignals + malwareSignals + phishingSignals;

  const safeRatio = Math.max(0, Math.min(1, safe / total));
  const threatRatio = Math.max(0, Math.min(1, threatSignals / total));
  const score = Math.round(Math.max(0, Math.min(1, safeRatio * 0.7 + (1 - threatRatio) * 0.3)) * 100);

  let label = "Critical";
  let color = "#ff4444";
  if (score >= 85) {
    label = "Optimal";
    color = "#39ff14";
  } else if (score >= 70) {
    label = "Guarded";
    color = "#a5e7ff";
  } else if (score >= 50) {
    label = "Risk Elevated";
    color = "#ffa500";
  }
  return { score, label, color };
}

function renderRecentEvents(scanHistory) {
  const tbody = byId("recent-events-body");
  if (!tbody) return;
  const items = Array.isArray(scanHistory) ? scanHistory.slice(0, 12) : [];
  if (!items.length) {
    tbody.innerHTML = `<tr><td class="px-6 py-3 text-[#859399]" colspan="4">No activity yet.</td></tr>`;
    return;
  }

  tbody.innerHTML = items
    .map((item) => {
      const label = esc(item.label || "unknown");
      const risk = n(item.risk);
      const ts = n(item.timestamp) * 1000;
      const time = ts ? new Date(ts).toLocaleString() : "-";
      const color =
        label === "safe" ? "#39ff14" : label === "suspicious" ? "#ffa500" : "#ff4444";
      return `
      <tr class="border-t border-white/5 hover:bg-[#1f2430]">
        <td class="px-6 py-3 max-w-[480px] truncate">${esc(item.url || "-")}</td>
        <td class="px-6 py-3"><span style="color:${color}" class="font-semibold uppercase">${label}</span></td>
        <td class="px-6 py-3">${risk}/100</td>
        <td class="px-6 py-3 text-right text-[#859399]">${esc(time)}</td>
      </tr>`;
    })
    .join("");
}

function render(stats) {
  byId("metric-threats-blocked").textContent = fmt(stats.threats_blocked);
  byId("metric-malware-detected").textContent = fmt(stats.malware_detected);
  byId("metric-suspicious-urls").textContent = fmt(stats.suspicious_urls);
  byId("metric-ads-trackers").textContent = fmt(stats.ads_trackers_blocked);
  byId("metric-phishing-attempts").textContent = fmt(stats.phishing_attempts);
  byId("metric-safe-traffic").textContent = fmt(stats.safe_traffic_count);
  byId("metric-total-scans").textContent = fmt(stats.total_scans);

  const security = computeNetworkScore(stats);
  byId("metric-network-score").textContent = `${security.score}%`;
  byId("metric-network-label").textContent = security.label;
  const bar = byId("metric-network-bar");
  bar.style.width = `${security.score}%`;
  bar.style.background = security.color;
  byId("metric-network-score").style.color = security.color;

  const h = bucket24h(stats.scan_history || []);
  drawLineChart(
    byId("threat-activity-chart"),
    h.map((x) => x.normal),
    h.map((x) => x.threat)
  );

  drawBars(byId("ads-bar-chart"), bucket7d(stats.activity_daily || {}, "ads"), "#00d2ff");
  drawBars(byId("phishing-bar-chart"), bucket7d(stats.activity_daily || {}, "phishing"), "#ff6b35");

  renderRecentEvents(stats.scan_history || []);
  const lastSync = byId("dashboard-last-sync");
  if (lastSync) {
    if (n(stats.total_scans) === 0) {
      lastSync.textContent = "No scan telemetry yet. Open a site or run a scan.";
    } else {
      lastSync.textContent = `Telemetry updated: ${new Date().toLocaleTimeString()}`;
    }
  }
}

async function refresh() {
  const stats = await SentinelUI.getStats();
  render(stats || {});
}

document.addEventListener("DOMContentLoaded", async () => {
  await refresh();
  setInterval(refresh, 5000);
  window.addEventListener("resize", refresh);
  if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      if (
        changes.threats_blocked ||
        changes.malware_detected ||
        changes.suspicious_urls ||
        changes.suspicious_events ||
        changes.ads_trackers_blocked ||
        changes.phishing_attempts ||
        changes.scan_history ||
        changes.activity_daily ||
        changes.safe_traffic_count ||
        changes.total_scans
      ) {
        refresh();
      }
    });
  }
});
