/**
 * Sentinel AI — Scan Complete Notification
 * CONDITION: When any file scan process finishes successfully.
 * TRIGGER: Immediately after download scan completes (BEFORE Safe Download).
 * SEVERITY: JUST NOW (info)
 * PURPOSE: Confirmation that scanning is done.
 * NO BUTTONS — informational only.
 * FLOW: User downloads → Scan Complete shows FIRST → then Safe Download appears.
 */
(function () {
  "use strict";
  if (!window.SentinelNotifBase) return;
  const NB = window.SentinelNotifBase;

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg?.type !== "SENTINEL_SHOW_SCAN_COMPLETE") return;
    const d = msg.notification || msg.data || {};
    const filename = d.filename || "file";

    NB.show({
      id: d.id || `scan-done-${Date.now()}`,
      kind: "scan_complete",
      severity: "info",
      badgeText: "JUST NOW",
      pulse: false,
      icon: "gear",
      title: "Scan Complete",
      message: `${filename} is safe for execution.`,
      filename: filename,
      buttons: [],
      autoCloseMs: 8000,
    });
    sendResponse({ ok: true });
    return true;
  });
})();
