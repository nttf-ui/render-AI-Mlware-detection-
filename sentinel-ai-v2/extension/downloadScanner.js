/**
 * Sentinel AI — Download Scanner Notification Bridge (Background Module)
 * Bridges download scan results to the separated notification content scripts.
 *
 * DOWNLOAD FLOW (correct order):
 *   1. User downloads any file (PDF, DOCX, ZIP, EXE, images, etc.)
 *   2. Background scans the file
 *   3. Scan completes → "Scan Complete" notification shows FIRST
 *   4. After 1.5s delay:
 *      - If SAFE → "Safe Download" notification appears
 *      - If MALWARE → "Malicious File Blocked" notification appears
 *
 * Loaded via importScripts() in the service worker.
 */

const SentinelDownloadScanner = {
  async notifyDownloadStarted(downloadItem) {
    const rawFilename = String(
      downloadItem?.filename || downloadItem?.suggestedFilename ||
      downloadItem?.byExtensionName || "download"
    );
    const shortName = rawFilename.split(/[/\\]/).pop() || rawFilename;
    const downloadId = downloadItem?.id || null;
    const scanningNotif = SentinelNotificationEngine.createDownloadScanning(shortName, downloadId);
    await SentinelNotificationEngine.dispatchToActiveTab(scanningNotif);
  },

  /**
   * Process a completed download scan and dispatch notifications in correct order.
   * Scan Complete shows FIRST, then Safe Download / Malicious Blocked after delay.
   */
  async notifyDownloadResult(downloadItem, result) {
    if (!result) return;

    const rawFilename = String(
      downloadItem?.filename || downloadItem?.suggestedFilename ||
      downloadItem?.byExtensionName || "download"
    );
    const shortName = rawFilename.split(/[/\\]/).pop() || rawFilename;
    const label = String(result.label || "safe").toLowerCase();
    const downloadId = downloadItem?.id || null;

    if (label === "safe") {
      // STEP 1: Show "Scan Complete" notification FIRST
      const completeNotif = SentinelNotificationEngine.createScanComplete(shortName);
      await SentinelNotificationEngine.dispatchToActiveTab(completeNotif);

      // STEP 2: After 1.5s delay, show "Safe Download" notification
      setTimeout(async () => {
        const safeNotif = SentinelNotificationEngine.createSafeDownload(shortName, downloadId);
        await SentinelNotificationEngine.dispatchToActiveTab(safeNotif);
      }, 1500);

    } else if (label === "malware" || label === "phishing") {
      // Quarantine the file first
      if (typeof SentinelQuarantine !== "undefined") {
        await SentinelQuarantine.add({
          filename: shortName,
          url: String(downloadItem?.finalUrl || downloadItem?.url || ""),
          label: label,
          risk_score: Number(result.risk_score || 0),
          confidence: Number(result.confidence || 0),
          engine: result.engine || "Sentinel AI",
          warnings: result.warnings || [],
          download_id: downloadId,
        });
      }

      // Show "Malicious File Blocked" notification
      const blockedNotif = SentinelNotificationEngine.createMaliciousBlocked(shortName, downloadId);
      await SentinelNotificationEngine.dispatchToActiveTab(blockedNotif);

    } else if (label === "suspicious") {
      // Show threat notification for suspicious files
      const threatNotif = SentinelNotificationEngine.createThreatDetected(
        `Suspicious file detected: "${shortName}". Manual review recommended.`, null
      );
      await SentinelNotificationEngine.dispatchToActiveTab(threatNotif);
    }
  },

  /** Handle "OPEN FILE" button */
  async openSafeFile(downloadId) {
    if (!downloadId || !chrome.downloads?.open) return false;
    try { await chrome.downloads.open(downloadId); return true; } catch { return false; }
  },

  /** Handle "DETAILS" button */
  async showDetails(filename) {
    try {
      const url = chrome.runtime.getURL("download_protection.html") +
        `?file=${encodeURIComponent(filename || "")}`;
      await chrome.tabs.create({ url, active: true });
    } catch {}
  },

  /** Handle "VIEW QUARANTINE" button */
  async showQuarantine() {
    try {
      const url = chrome.runtime.getURL("download_protection.html") + "?view=quarantine";
      await chrome.tabs.create({ url, active: true });
    } catch {}
  },
};
