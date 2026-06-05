/**
 * Sentinel AI — Threat Detected Notification
 * CONDITION: When dangerous script, exploit, or suspicious behavior detected.
 * TRIGGERS:
 *   - Browser exploit attempt
 *   - Crypto miner detected
 *   - Drive-by malware
 *   - Dangerous extension behavior
 *   - Script injection
 *   - System-level suspicious activity
 * BEHAVIOR: Stop script, isolate tab, emergency response.
 * SEVERITY: URGENT
 * BUTTONS: ISOLATE NODE | DETAILS
 * AUTO-ACTION: Auto-isolates after 20s countdown.
 */
(function () {
  "use strict";
  if (!window.SentinelNotifBase) return;
  const NB = window.SentinelNotifBase;

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg?.type !== "SENTINEL_SHOW_THREAT_DETECTED") return;
    const d = msg.notification || msg.data || {};

    NB.show({
      id: d.id || `threat-${Date.now()}`,
      kind: "threat_detected",
      severity: "urgent",
      badgeText: "URGENT",
      pulse: true,
      icon: "alertTriangle",
      title: "Threat Detected",
      message: d.message || "Suspicious activity blocked in kernel node.",
      highlights: ["Suspicious activity"],
      tabId: d.tabId || null,
      buttons: [
        { id: "isolate", label: "ISOLATE NODE", style: "danger" },
        { id: "details", label: "DETAILS", style: "secondary" },
      ],
      countdownMs: 20000,
      autoAction: "isolate",
    });
    sendResponse({ ok: true });
    return true;
  });
})();
