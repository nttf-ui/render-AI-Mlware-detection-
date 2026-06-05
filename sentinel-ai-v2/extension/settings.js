function byId(id) {
  return document.getElementById(id);
}

function push(updates) {
  if (typeof chrome === "undefined" || !chrome.runtime?.sendMessage) return;
  chrome.runtime.sendMessage({ type: "UPDATE_SETTINGS", updates }, () => {
    const status = byId("settings-sync-status");
    if (status) status.textContent = "Settings synced to extension.";
  });
}

function bindToggle(id, settingKey, defaultValue = true, onChange = null) {
  const el = byId(id);
  if (!el) return;
  el.checked = defaultValue;
  el.addEventListener("change", () => {
    push({ [settingKey]: !!el.checked });
    if (typeof onChange === "function") onChange(!!el.checked);
  });
}

function bindGroupedToggle(id, keys, defaultValue = true, extraOn = {}) {
  const el = byId(id);
  if (!el) return;
  el.checked = defaultValue;
  el.addEventListener("change", () => {
    const enabled = !!el.checked;
    const updates = {};
    keys.forEach((key) => {
      updates[key] = enabled;
    });
    if (enabled) Object.assign(updates, extraOn);
    push(updates);
  });
}

function linkMirroredToggles(primaryId, mirrorId) {
  const primary = byId(primaryId);
  const mirror = byId(mirrorId);
  if (!primary || !mirror) return;
  mirror.checked = primary.checked;
  primary.addEventListener("change", () => {
    mirror.checked = primary.checked;
  });
  mirror.addEventListener("change", () => {
    primary.checked = mirror.checked;
    primary.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

function setToggleDisabled(id, disabled) {
  const input = byId(id);
  if (!input) return;
  input.disabled = !!disabled;
  const container = input.closest("label") || input.parentElement;
  if (container) {
    container.style.opacity = disabled ? "0.55" : "1";
    container.style.pointerEvents = disabled ? "none" : "";
  }
}

function applyMasterProtectionState(enabled) {
  [
    "set-real-time-scan",
    "set-ad-suite",
    "set-download-suite",
    "set-weekly-reports",
    "set-system-status",
    "set-threat-alerts",
    "set-notif-phishing-alert",
    "set-notif-malicious-blocked",
    "set-notif-scan-complete",
    "set-notif-download-scanning",
    "set-notif-safe-download",
    "set-notif-threat-detected",
    "set-notif-weekly-scan",
  ].forEach((id) => setToggleDisabled(id, !enabled));

  const status = byId("settings-sync-status");
  if (status) {
    status.textContent = enabled
      ? "Protection engine enabled. Individual controls are active."
      : "Protection engine disabled. Scanning, blocking, ads, trackers, and downloads are paused.";
  }
}

function parseDomainPolicy(text) {
  const allowlist = [];
  const blocklist = [];
  String(text || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .forEach((line) => {
      const isBlock = /\[block\]$/i.test(line);
      const domain = line.replace(/\s*\[block\]$/i, "").trim().toLowerCase();
      if (!domain) return;
      if (isBlock) blocklist.push(domain);
      else allowlist.push(domain);
    });
  return { allowlist, blocklist };
}

function formatDomainPolicy(settings) {
  const allowlist = Array.isArray(settings.domain_policy_allowlist)
    ? settings.domain_policy_allowlist
    : [];
  const blocklist = Array.isArray(settings.domain_policy_blocklist)
    ? settings.domain_policy_blocklist
    : [];
  return [
    ...allowlist,
    ...blocklist.map((domain) => `${domain} [BLOCK]`),
  ].join("\n");
}

function bindDomainPolicy(settings) {
  const input = byId("domain-policy-input");
  if (!input) return;
  input.value = formatDomainPolicy(settings);
  let timer = null;
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      const parsed = parseDomainPolicy(input.value);
      push({
        domain_policy_allowlist: parsed.allowlist,
        domain_policy_blocklist: parsed.blocklist,
      });
    }, 350);
  });
}

function renderApiStatus(status) {
  const list = byId("api-status-list");
  if (!list) return;
  const order = [
    ["google_safe_browsing", "Google Safe Browsing"],
    ["virustotal", "VirusTotal"],
    ["urlhaus", "URLhaus"],
    ["malwarebazaar", "MalwareBazaar"],
    ["phishtank", "PhishTank"],
    ["abuseipdb", "AbuseIPDB"],
    ["ipqualityscore", "IPQualityScore"],
    ["alienvault_otx", "AlienVault OTX"],
    ["shodan_internetdb", "Shodan InternetDB"],
  ];
  list.innerHTML = order.map(([key, label]) => {
    const item = status?.[key] || {};
    const configured = item.configured === true;
    const color = configured ? "#39ff14" : "#ffa500";
    const state = configured ? "Connected" : "Missing";
    const note = item.note ? ` · ${item.note}` : "";
    return `
      <div class="flex items-center justify-between rounded-lg bg-surface-container-lowest px-3 py-2 border border-outline-variant/10">
        <span class="text-on-surface">${label}</span>
        <span class="text-[10px] font-bold uppercase tracking-widest" style="color:${color};">${state}${note}</span>
      </div>
    `;
  }).join("");
}

async function refreshApiStatus() {
  const list = byId("api-status-list");
  if (list) list.innerHTML = '<div class="text-on-surface-variant">Checking backend API keys...</div>';
  try {
    const response = await fetch("http://127.0.0.1:8000/api/v1/threat-intel/status");
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    renderApiStatus(await response.json());
  } catch (error) {
    if (list) {
      list.innerHTML = `<div class="rounded-lg border border-[#ffb4ab]/20 bg-[#ffb4ab]/10 px-3 py-2 text-[#ffb4ab]">Backend offline or status endpoint unavailable. Start backend, then refresh.</div>`;
    }
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  const settings = await SentinelUI.getSettings();

  // ── All protection toggles ──────────────────────────────────────────────
  bindToggle("set-protection-enabled", "protection_enabled", settings.protection_enabled !== false, applyMasterProtectionState);
  bindToggle("set-system-status", "live_monitoring", settings.live_monitoring !== false);
  bindToggle("set-weekly-reports", "weekly_reports_enabled", settings.weekly_reports_enabled !== false);
  bindToggle("set-threat-alerts", "threat_alerts_enabled", settings.threat_alerts_enabled !== false);
  bindToggle("set-notif-phishing-alert", "notif_phishing_alert_enabled", settings.notif_phishing_alert_enabled !== false);
  bindToggle("set-notif-malicious-blocked", "notif_malicious_blocked_enabled", settings.notif_malicious_blocked_enabled !== false);
  bindToggle("set-notif-scan-complete", "notif_scan_complete_enabled", settings.notif_scan_complete_enabled !== false);
  bindToggle("set-notif-download-scanning", "notif_download_scanning_enabled", settings.notif_download_scanning_enabled !== false);
  bindToggle("set-notif-safe-download", "notif_safe_download_enabled", settings.notif_safe_download_enabled !== false);
  bindToggle("set-notif-threat-detected", "notif_threat_detected_enabled", settings.notif_threat_detected_enabled !== false);
  bindToggle("set-notif-weekly-scan", "notif_weekly_scan_enabled", settings.notif_weekly_scan_enabled !== false);
  bindGroupedToggle(
    "set-real-time-scan",
    ["real_time_scan", "web_protection"],
    settings.real_time_scan !== false && settings.web_protection !== false,
    {
      malware_protection: true,
      phishing_protection: true,
      block_threats: true,
      block_suspicious: true,
      script_blocking: true,
    }
  );
  bindGroupedToggle(
    "set-ad-suite",
    ["ad_block_enabled", "tracker_block_enabled", "popup_block_enabled", "youtube_strict_blocking"],
    settings.ad_block_enabled !== false &&
      settings.tracker_block_enabled !== false &&
      settings.popup_block_enabled !== false &&
      settings.youtube_strict_blocking !== false
  );
  bindGroupedToggle(
    "set-download-suite",
    ["download_protection", "download_pause_until_safe"],
    settings.download_protection !== false,
    {
      block_threats: true,
      block_suspicious: true,
    }
  );
  linkMirroredToggles("set-download-suite", "set-download-suite-mirror");
  applyMasterProtectionState(settings.protection_enabled !== false);
  bindDomainPolicy(settings);
  if (byId("api-status-list")) {
    byId("refresh-api-status")?.addEventListener("click", refreshApiStatus);
    refreshApiStatus();
  }

  // Update Engine button
  const updateBtn = Array.from(document.querySelectorAll("button")).find((b) =>
    b.textContent.includes("Update Engine")
  );
  if (updateBtn) {
    updateBtn.addEventListener("click", async () => {
      updateBtn.textContent = "Syncing...";
      updateBtn.disabled = true;
      try {
        const res = await fetch("http://127.0.0.1:8000/health");
        if (res.ok) {
          alert("✅ Backend connected. All protection settings synced successfully.");
        } else {
          alert("⚠️ Backend responded with error. Check the server.");
        }
      } catch {
        alert("❌ Cannot reach backend at http://127.0.0.1:8000. Make sure it is running.");
      }
      updateBtn.textContent = "Update Engine";
      updateBtn.disabled = false;
    });
  }
});


