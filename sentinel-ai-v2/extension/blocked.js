/**
 * Sentinel AI — Blocked Page Controller (blocked.js)
 *
 * TWO BUTTON BEHAVIOURS:
 *
 *  ← Return to Secure Environment
 *      • Sends BLOCK_SITE_PERMANENTLY to background.js
 *      • Background adds a hard DNR session rule → next visit = ERR_BLOCKED_BY_CLIENT
 *      • Hostname is persisted in storage → rule re-applied after browser restart
 *      • Then navigates back in history (or opens new tab if no history)
 *
 *  ⚠ Continue with This Site
 *      • Sends BYPASS_SITE to background.js
 *      • Background registers a SINGLE-USE per-tab bypass token (in memory only)
 *      • Navigates to the original URL — the bypass is consumed on arrival
 *      • Next visit to the SAME site → blocked page shown again (must choose every time)
 *      • Nothing is written to storage; no permanent change is made
 */
(() => {
  const params   = new URLSearchParams(location.search);
  const label    = params.get("label") || "threat";
  const risk     = Number(params.get("risk") || 0);
  const url      = params.get("url") || "unknown";
  const lower    = label.toLowerCase();

  // ── Hostname (used by both buttons) ───────────────────────
  let hostname = "";
  try { hostname = new URL(url).hostname.toLowerCase(); } catch { hostname = url; }

  // ── Confidence value (derived from risk score) ─────────────
  const confidence = Math.min(risk + (risk > 80 ? 5.4 : risk > 50 ? 3.2 : 1.8), 100);

  // ── Status badge text ──────────────────────────────────────
  const statusMessages = {
    malware:   "CONNECTION TERMINATED: MALICIOUS SITE DETECTED",
    phishing:  "CONNECTION TERMINATED: PHISHING SITE DETECTED",
    suspicious:"CONNECTION FLAGGED: SUSPICIOUS ACTIVITY DETECTED",
  };
  const statusText = document.getElementById("status-text");
  if (statusText) statusText.textContent = statusMessages[lower] || statusMessages.malware;

  // ── Status badge colour ────────────────────────────────────
  const statusBadge = document.getElementById("status-badge");
  if (statusBadge && lower === "phishing") {
    statusBadge.style.borderColor = "rgba(255, 107, 53, 0.25)";
    statusBadge.style.color       = "#ff8f5e";
    statusBadge.style.background  = "rgba(255, 107, 53, 0.06)";
  } else if (statusBadge && lower === "suspicious") {
    statusBadge.style.borderColor = "rgba(255, 165, 0, 0.25)";
    statusBadge.style.color       = "#ffa500";
    statusBadge.style.background  = "rgba(255, 165, 0, 0.06)";
  }

  // ── Description ────────────────────────────────────────────
  const descEl = document.getElementById("description");
  const descriptions = {
    malware:
      'Our advanced machine learning core has identified patterns consistent with <strong>data exfiltration</strong> and <strong>unauthorized software installation</strong> on this domain.',
    phishing:
      'Our advanced machine learning core has identified patterns consistent with <strong>credential harvesting</strong> and <strong>identity theft operations</strong> on this domain.',
    suspicious:
      'Our advanced machine learning core has identified patterns consistent with <strong>suspicious network behavior</strong> and <strong>potential security risks</strong> on this domain.',
  };
  if (descEl) descEl.innerHTML = descriptions[lower] || descriptions.malware;

  // ── URL display ────────────────────────────────────────────
  const urlDisplay = document.getElementById("url-display");
  if (urlDisplay) urlDisplay.textContent = url;

  // ── Animated confidence counter ────────────────────────────
  const confVal = document.getElementById("confidence-value");
  if (confVal) {
    const target    = confidence;
    const duration  = 1200;
    const startTime = performance.now();
    function animateCounter(now) {
      const progress = Math.min((now - startTime) / duration, 1);
      const eased    = 1 - Math.pow(1 - progress, 3);
      confVal.textContent = (eased * target).toFixed(1) + "%";
      if (progress < 1) requestAnimationFrame(animateCounter);
    }
    requestAnimationFrame(animateCounter);
  }

  // ── Risk bar ───────────────────────────────────────────────
  const riskBarFill = document.getElementById("risk-bar-fill");
  if (riskBarFill) {
    setTimeout(() => { riskBarFill.style.width = Math.min(confidence, 100) + "%"; }, 400);
  }

  // ── Threat category ────────────────────────────────────────
  const catEl = document.getElementById("threat-category");
  const categoryNames = {
    malware:   "Security Threat (Malware)",
    phishing:  "Phishing Attack (Credential Theft)",
    suspicious:"Suspicious Activity (Unverified)",
  };
  if (catEl) catEl.textContent = categoryNames[lower] || "Security Threat (Malware)";

  // ── Protection status ──────────────────────────────────────
  const protEl = document.getElementById("protection-status");
  if (protEl) { protEl.textContent = "Automated Shield Active"; protEl.className = "info-cell-value text-green"; }

  // ── Detection logic ────────────────────────────────────────
  const detEl = document.getElementById("detection-logic");
  if (detEl) detEl.textContent = "Sentinel AI ML-X5";

  // ── Timestamp ──────────────────────────────────────────────
  const tsEl = document.getElementById("timestamp");
  if (tsEl) tsEl.textContent = new Date().toLocaleString();

  // ── Helper: send a chrome message and await the response ──
  function sendMsg(payload) {
    return new Promise((resolve) => {
      if (typeof chrome === "undefined" || !chrome.runtime?.sendMessage) { resolve(null); return; }
      try {
        chrome.runtime.sendMessage(payload, (resp) => {
          if (chrome.runtime.lastError) { /* ignore */ }
          resolve(resp || null);
        });
      } catch { resolve(null); }
    });
  }

  // ── Helper: go back to the previous safe page ─────────────
  function goBackSafe() {
    if (history.length > 1) {
      history.back();
    } else {
      window.location.href = "chrome://newtab";
    }
  }

  // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  //  BUTTON 1 — Return to Secure Environment
  //  → Hard-blocks the site (ERR_BLOCKED_BY_CLIENT next visit)
  //  → Goes back to previous page
  // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  const backBtn = document.getElementById("go-back");
  if (backBtn) {
    backBtn.addEventListener("click", async () => {
      backBtn.disabled      = true;
      backBtn.style.opacity = "0.7";
      backBtn.style.cursor  = "not-allowed";

      // Tell background to add a hard DNR block rule + persist it
      await sendMsg({
        type:    "BLOCK_SITE_PERMANENTLY",
        payload: { url, hostname },
      });

      // Navigate back to the safe page
      goBackSafe();
    });
  }

  // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  //  BUTTON 2 — Continue with This Site (single-use bypass)
  //  → Background registers a one-time per-tab bypass token
  //  → Navigates to the original URL (block is lifted once)
  //  → NEXT visit → blocked page is shown again
  // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  const continueBtn = document.getElementById("continue-anyway");
  if (continueBtn) {
    continueBtn.addEventListener("click", async () => {
      continueBtn.disabled      = true;
      continueBtn.style.opacity = "0.6";
      continueBtn.style.cursor  = "not-allowed";
      const icon = continueBtn.querySelector(".continue-btn-icon");
      if (icon) icon.textContent = "⟳";

      try {
        // Register the single-use bypass in background (uses sender.tab.id automatically)
        await sendMsg({
          type:    "BYPASS_SITE",
          payload: { url, hostname, label: lower, risk_score: risk },
        });

        // Navigate to the original site — bypass token consumed on arrival
        window.location.href = url;

      } catch (err) {
        continueBtn.disabled      = false;
        continueBtn.style.opacity = "";
        continueBtn.style.cursor  = "";
        if (icon) icon.textContent = "⚠";
        console.warn("[Sentinel AI] Bypass failed:", err?.message || err);
      }
    });
  }

  // ── Record this block event ────────────────────────────────
  sendMsg({
    type:    "RECORD_SCAN_RESULT",
    payload: {
      url,
      label: lower,
      risk_score: risk,
      kind: "blocked",
      timestamp: Math.floor(Date.now() / 1000),
    },
  });
})();
