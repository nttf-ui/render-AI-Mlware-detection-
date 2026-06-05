/**
 * Sentinel AI — Popup Script (popup.js)
 * Loads real stats from storage, scans current tab, shows live results.
 * Auth-aware: shows Sign In button for unauthenticated users instead of redirecting.
 */

const API_BASE = "http://127.0.0.1:8000/api/v1";

// ── Helpers ────────────────────────────────────────────────────────────────
function el(id) { return document.getElementById(id); }

function timeoutSignal(ms) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  return {
    signal: controller.signal,
    clear: () => clearTimeout(timer),
  };
}

function setRiskUI(label, riskScore, confidence) {
  const scoreEl  = el("score-number");
  const statusEl = el("status-text");
  const detailEl = el("status-detail");
  const ringEl   = el("score-ring");
  const dotEl    = el("status-dot");

  const pct = Math.round(100 - riskScore);   // invert: high score = safe
  scoreEl.textContent = pct;

  // Ring: dashoffset from 282 (0%) to 0 (100%)
  const offset = 282 - (282 * pct / 100);
  if (ringEl) ringEl.style.strokeDashoffset = offset;

  const cfg = {
    malware:    { text:"Malware Detected",      sub:"Dangerous — do not proceed",  color:"#ff4444", dot:"#ff4444" },
    phishing:   { text:"Phishing Detected",     sub:"Credential theft attempt",    color:"#ff6b35", dot:"#ff6b35" },
    suspicious: { text:"Suspicious Activity",   sub:"Proceed with caution",        color:"#ffa500", dot:"#ffa500" },
    safe:       { text:"System Protected",      sub:`AI engine monitoring — ${Math.round(confidence*100)}% confident`, color:"#39ff14", dot:"#39ff14" },
  };
  const c = cfg[label] || cfg.safe;
  if (statusEl) statusEl.textContent = c.text;
  if (detailEl) detailEl.textContent = c.sub;
  if (ringEl)   ringEl.style.stroke  = c.color;
  if (dotEl) {
    dotEl.style.background = c.dot;
    dotEl.style.filter     = `drop-shadow(0 0 6px ${c.dot})`;
  }
}

function timeAgo(ts) {
  const diff = Math.round((Date.now() - ts * 1000) / 1000);
  if (diff < 60)   return `${diff}s ago`;
  if (diff < 3600) return `${Math.round(diff/60)}m ago`;
  return `${Math.round(diff/3600)}h ago`;
}

// ── Backend ping indicator ─────────────────────────────────────────────────
async function checkBackend() {
  const indicator = el("backend-indicator");
  const label     = el("backend-label");
  const timeout = timeoutSignal(2000);
  try {
    const r = await fetch("http://127.0.0.1:8000/health", { signal: timeout.signal });
    if (r.ok) {
      if (indicator) indicator.style.background = "#39ff14";
      if (label)     label.textContent = "Protected";
      return true;
    }
  } catch {} finally {
    timeout.clear();
  }
  if (indicator) indicator.style.background = "#ffa500";
  if (label)     label.textContent = "Offline Mode";
  return false;
}

// ── Scan current tab ───────────────────────────────────────────────────────
async function scanCurrentTab() {
  const lastScanEl = el("last-scan");
  chrome.runtime.sendMessage({ type: "GET_TAB_RESULT" }, async (res) => {
    if (res?.ok && res.result) {
      setRiskUI(res.result.label, res.result.risk_score, res.result.confidence);
      if (lastScanEl) lastScanEl.textContent = `Last scan: ${timeAgo(res.result.timestamp)}`;
      showWarnings(res.result.warnings || []);
    } else {
      // Trigger a fresh scan
      chrome.tabs.query({ active:true, currentWindow:true }, async (tabs) => {
        const url = tabs[0]?.url;
        if (!url || !url.startsWith("http")) return;
        if (lastScanEl) lastScanEl.textContent = "Scanning…";
        chrome.runtime.sendMessage({ type:"SCAN_URL", url }, (resp) => {
          if (resp?.ok && resp.result) {
            setRiskUI(resp.result.label, resp.result.risk_score, resp.result.confidence);
            if (lastScanEl) lastScanEl.textContent = "Just now";
            showWarnings(resp.result.warnings || []);
          }
        });
      });
    }
  });
}

function escHtml(s) {
  return String(s || "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function showWarnings(warnings) {
  const box = el("warnings-box");
  if (!box) return;
  if (!warnings.length) { box.style.display = "none"; return; }
  box.style.display = "block";
  box.innerHTML = warnings.map(w =>
    `<div class="flex items-start gap-1.5 text-[9px] text-[#ffa500]">
       <span style="font-size:11px;" class="material-symbols-outlined flex-shrink-0">warning</span>
       <span>${escHtml(w)}</span>
     </div>`
  ).join("");
}

// ── Load stats from storage ────────────────────────────────────────────────
function loadStats() {
  chrome.runtime.sendMessage({ type:"GET_STATS" }, (res) => {
    if (!res?.ok) return;
    const d = res.data;
    const set = (id, val) => { const e = el(id); if (e) e.textContent = val; };
    set("stat-blocked",    (d.threats_blocked  || 0).toLocaleString());
    set("stat-malware",    (d.malware_detected || 0).toLocaleString());
    set("stat-suspicious", (d.suspicious_urls  || 0).toLocaleString());
  });
}

// ── Quick Scan button ──────────────────────────────────────────────────────
function bindQuickScan() {
  const btn = el("quick-scan-btn");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    btn.textContent = "Scanning…";
    btn.disabled = true;
    chrome.tabs.query({ active:true, currentWindow:true }, (tabs) => {
      const url = tabs[0]?.url;
      if (!url) { btn.textContent = "Run Quick Scan"; btn.disabled = false; return; }
      chrome.runtime.sendMessage({ type:"SCAN_URL", url }, (resp) => {
        btn.textContent = "Run Quick Scan";
        btn.disabled = false;
        if (resp?.ok && resp.result) {
          setRiskUI(resp.result.label, resp.result.risk_score, resp.result.confidence);
          showWarnings(resp.result.warnings || []);
          loadStats();
        }
      });
    });
  });
}

// ── Auth UI management ─────────────────────────────────────────────────────
function showAuthUI(isAuthenticated, profileData) {
  const signinBtn = el("signin-header-btn");
  const userBadge = el("user-badge");
  const userBadgeName = el("user-badge-name");
  const overlay = el("auth-overlay");
  const protectionStatus = el("protection-status");

  if (isAuthenticated) {
    // Show user badge, hide sign in button
    if (signinBtn) signinBtn.style.display = "none";
    if (userBadge) {
      userBadge.style.display = "flex";
      if (userBadgeName && profileData?.profile_name) {
        userBadgeName.textContent = profileData.profile_name;
      }
    }
    if (overlay) overlay.classList.remove("visible");
    if (protectionStatus) {
      protectionStatus.textContent = "Active";
      protectionStatus.style.color = "#39ff14";
    }
  } else {
    // Show sign in button, hide user badge
    if (signinBtn) signinBtn.style.display = "flex";
    if (userBadge) userBadge.style.display = "none";
    if (protectionStatus) {
      protectionStatus.textContent = "Limited";
      protectionStatus.style.color = "#ffa500";
    }
  }
}

function bindAuthOverlay() {
  const signinBtn = el("signin-header-btn");
  const overlay = el("auth-overlay");
  const closeBtn = el("overlay-close-btn");

  if (signinBtn && overlay) {
    signinBtn.addEventListener("click", () => {
      overlay.classList.add("visible");
    });
  }

  if (closeBtn && overlay) {
    closeBtn.addEventListener("click", () => {
      overlay.classList.remove("visible");
    });
  }
}

// ── Init ──────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  bindAuthOverlay();

  chrome.storage.local.get(["profile_logged_in", "auth_token", "profile_name", "profile_email"], (auth) => {
    const isAuthenticated = auth?.profile_logged_in === true && !!auth?.auth_token;

    showAuthUI(isAuthenticated, auth);

    // Always load basic UI regardless of auth
    checkBackend();
    loadStats();
    bindQuickScan();

    if (isAuthenticated) {
      // Full scan only when authenticated
      scanCurrentTab();
    } else {
      // Show basic status without full scanning
      const statusEl = el("status-text");
      const detailEl = el("status-detail");
      const scoreEl = el("score-number");
      if (statusEl) statusEl.textContent = "Sign In for Full Protection";
      if (detailEl) detailEl.textContent = "Authenticate to enable real-time AI scanning.";
      if (scoreEl) scoreEl.textContent = "—";
    }
  });
});
