/**
 * Sentinel AI — Malicious File Blocked Notification
 * CONDITION: When downloaded file is detected as malicious/suspicious.
 * TRIGGER: When VirusTotal, file hash, MIME, or extension analysis flags malware.
 * BEHAVIOR: Download canceled, file quarantined, execution prevented.
 * SEVERITY: CRITICAL
 * BUTTONS: VIEW QUARANTINE | DETAILS
 */
(function () {
  "use strict";
  if (!window.SentinelNotifBase) return;
  const NB = window.SentinelNotifBase;

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg?.type !== "SENTINEL_SHOW_MALICIOUS_BLOCKED") return;
    const d = msg.notification || msg.data || {};
    const filename = d.filename || "file";

    NB.show({
      id: d.id || `malicious-${Date.now()}`,
      kind: "malicious_blocked",
      severity: "critical",
      badgeText: "JUST NOW",
      pulse: false,
      icon: "shieldX",
      title: "Malicious File Blocked",
      message: `Suspicious activity detected in "${filename}". Quarantined.`,
      highlights: ["Suspicious activity"],
      filename: filename,
      downloadId: d.downloadId || d.download_id || null,
      buttons: [
        { id: "view-quarantine", label: "VIEW QUARANTINE", style: "danger" },
        { id: "details", label: "DETAILS", style: "secondary" },
      ],
      autoCloseMs: 20000,
    });
    sendResponse({ ok: true });
    return true;
  });
})();
