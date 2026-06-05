/**
 * Sentinel AI — Download Scanning Notification
 * CONDITION: Immediately when browser download starts.
 * FLOW: Download starts -> scanning notice -> scan complete -> safe/malicious verdict.
 */
(function () {
  "use strict";
  if (!window.SentinelNotifBase) return;
  const NB = window.SentinelNotifBase;

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg?.type !== "SENTINEL_SHOW_DOWNLOAD_SCANNING") return;
    const d = msg.notification || msg.data || {};
    const filename = d.filename || "file";

    NB.show({
      id: d.id || `scan-start-${Date.now()}`,
      kind: "download_scanning",
      severity: "info",
      badgeText: "SCANNING",
      pulse: false,
      icon: "gear",
      title: "Download Scanning",
      message: `Analyzing ${filename} for threats before release.`,
      filename: filename,
      downloadId: d.downloadId || d.download_id || null,
      buttons: [],
      autoCloseMs: 5000,
    });
    sendResponse({ ok: true });
    return true;
  });
})();

