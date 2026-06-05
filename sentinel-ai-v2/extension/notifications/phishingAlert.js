/**
 * Sentinel AI — Phishing Attempt Detected Notification
 * CONDITION: When user opens a phishing/malicious website (HTTP/HTTPS only).
 * TRIGGER: During page loading, before full page access, when scan returns phishing/malware.
 * SEVERITY: CRITICAL
 * BUTTONS: BLOCK SITE | CONTINUE
 * AUTO-ACTION: Auto-blocks after 15s countdown. If risk > 85, CONTINUE is disabled.
 */
(function () {
  "use strict";
  if (!window.SentinelNotifBase) return;
  const NB = window.SentinelNotifBase;

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg?.type !== "SENTINEL_SHOW_PHISHING_ALERT") return;
    const d = msg.notification || msg.data || {};
    const riskScore = Number(d.riskScore || d.risk_score || 0);
    const forceBlock = riskScore > 85;

    NB.show({
      id: d.id || `phishing-${Date.now()}`,
      kind: "phishing",
      severity: "critical",
      badgeText: "CRITICAL",
      pulse: true,
      icon: "shieldAlert",
      title: "Phishing Attempt Detected",
      message: "This website has been identified as a phishing threat. Proceed with extreme caution.",
      highlights: ["phishing threat"],
      url: d.url || "",
      riskScore: riskScore,
      tabId: d.tabId || null,
      buttons: [
        { id: "block", label: "BLOCK SITE", style: "danger" },
        { id: "continue", label: "CONTINUE", style: "secondary", disabled: forceBlock },
      ],
      countdownMs: 15000,
      autoAction: "block",
    });
    sendResponse({ ok: true });
    return true;
  });
})();
