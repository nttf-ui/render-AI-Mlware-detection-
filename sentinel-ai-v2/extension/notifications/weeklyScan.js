/**
 * Sentinel AI — Weekly Security Scan Notification
 * CONDITION: Triggers once every 7 days via chrome.alarms (prefers weekends).
 * TRIGGER: After extension install, recurring weekly. Not daily.
 * SEVERITY: SCHEDULED
 * BUTTONS: SCAN NOW | LATER
 * SCAN NOW: Scans history + downloads + visited domains.
 * LATER: Delays 24 hours.
 */
(function () {
  "use strict";
  if (!window.SentinelNotifBase) return;
  const NB = window.SentinelNotifBase;

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg?.type !== "SENTINEL_SHOW_WEEKLY_SCAN") return;
    const d = msg.notification || msg.data || {};

    NB.show({
      id: d.id || `weekly-${Date.now()}`,
      kind: "weekly_scan",
      severity: "scheduled",
      badgeText: "SCHEDULED",
      pulse: false,
      icon: "calendar",
      title: "Weekly Security Scan",
      message: "Your weekly Sentinel AI check is due. Scan now to ensure continued protection.",
      buttons: [
        { id: "scan-now", label: "SCAN NOW", style: "primary" },
        { id: "later", label: "LATER", style: "secondary" },
      ],
      autoCloseMs: 60000,
    });
    sendResponse({ ok: true });
    return true;
  });
})();
