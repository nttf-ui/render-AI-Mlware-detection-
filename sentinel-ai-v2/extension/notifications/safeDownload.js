/**
 * Sentinel AI — Safe Download Notification
 * CONDITION: When user downloads ANY file and scan result = safe.
 * TRIGGER: AFTER Scan Complete notification has been shown.
 * SUPPORTED: PDF, DOCX, XLSX, ZIP, EXE, images, all browser downloads.
 * SEVERITY: SAFE
 * BUTTONS: OPEN FILE | DETAILS
 * FLOW: Download → Scan Complete (first) → Safe Download (second).
 */
(function () {
  "use strict";
  if (!window.SentinelNotifBase) return;
  const NB = window.SentinelNotifBase;

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg?.type !== "SENTINEL_SHOW_SAFE_DOWNLOAD") return;
    const d = msg.notification || msg.data || {};
    const filename = d.filename || "file";

    NB.show({
      id: d.id || `safe-dl-${Date.now()}`,
      kind: "safe_download",
      severity: "safe",
      badgeText: "SAFE",
      pulse: false,
      icon: "checkCircle",
      title: "Safe Download",
      message: `Document ${filename} has been verified as safe.`,
      filename: filename,
      downloadId: d.downloadId || d.download_id || null,
      buttons: [
        { id: "open-file", label: "OPEN FILE", style: "primary" },
        { id: "details", label: "DETAILS", style: "secondary" },
      ],
      autoCloseMs: 12000,
    });
    sendResponse({ ok: true });
    return true;
  });
})();
