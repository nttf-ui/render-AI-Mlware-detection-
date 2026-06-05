/**
 * Sentinel AI — Notification Engine (Background Module)
 * Dispatches type-specific messages to the separated notification content scripts.
 * Each notification type has its own content script listener.
 * Loaded via importScripts() in the service worker.
 */

const SentinelNotificationEngine = {
  _idCounter: 0,
  _nextId(prefix) { return `${prefix}-${Date.now()}-${++this._idCounter}`; },
  SETTING_BY_KIND: {
    download_scanning: "notif_download_scanning_enabled",
    phishing: "notif_phishing_alert_enabled",
    weekly_scan: "notif_weekly_scan_enabled",
    safe_download: "notif_safe_download_enabled",
    scan_complete: "notif_scan_complete_enabled",
    malicious_blocked: "notif_malicious_blocked_enabled",
    threat_detected: "notif_threat_detected_enabled",
  },

  /**
   * Message type mapping — each notification kind has its own message type
   * that the corresponding content script listens for.
   */
  MESSAGE_TYPES: {
    download_scanning: "SENTINEL_SHOW_DOWNLOAD_SCANNING",
    phishing: "SENTINEL_SHOW_PHISHING_ALERT",
    weekly_scan: "SENTINEL_SHOW_WEEKLY_SCAN",
    safe_download: "SENTINEL_SHOW_SAFE_DOWNLOAD",
    scan_complete: "SENTINEL_SHOW_SCAN_COMPLETE",
    malicious_blocked: "SENTINEL_SHOW_MALICIOUS_BLOCKED",
    threat_detected: "SENTINEL_SHOW_THREAT_DETECTED",
  },

  async _isEnabled(notification) {
    const kind = notification?.kind;
    const settingKey = this.SETTING_BY_KIND[kind];
    if (!settingKey) return true;
    try {
      const cfg = await chrome.storage.local.get([
        "protection_enabled",
        "threat_alerts_enabled",
        settingKey,
      ]);
      if (cfg.protection_enabled === false) return false;
      if (cfg.threat_alerts_enabled === false) return false;
      if (cfg[settingKey] === false) return false;
      return true;
    } catch {
      return true;
    }
  },

  /**
   * Dispatch notification to a specific tab using the type-specific message.
   */
  async dispatch(tabId, notification) {
    if (!(await this._isEnabled(notification))) return;
    this._fallbackNative(notification);
    if (!tabId) return this.dispatchToActiveTab(notification);
    const msgType = this.MESSAGE_TYPES[notification.kind] || "SENTINEL_SHOW_NOTIFICATION";
    try {
      await chrome.tabs.sendMessage(tabId, { type: msgType, notification, data: notification });
    } catch {
      this._fallbackNative(notification);
    }
  },

  /**
   * Dispatch to the currently active tab. Falls back to any HTTP tab.
   */
  async dispatchToActiveTab(notification) {
    if (!(await this._isEnabled(notification))) return;
    this._fallbackNative(notification);
    const msgType = this.MESSAGE_TYPES[notification.kind] || "SENTINEL_SHOW_NOTIFICATION";
    try {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      const tab = tabs?.[0];
      if (tab?.id && tab.id > 0) {
        try {
          await chrome.tabs.sendMessage(tab.id, { type: msgType, notification, data: notification });
          return;
        } catch { /* content script not ready */ }
      }
      const allTabs = await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] });
      for (const t of allTabs) {
        try {
          await chrome.tabs.sendMessage(t.id, { type: msgType, notification, data: notification });
          return;
        } catch { continue; }
      }
      this._fallbackNative(notification);
    } catch {
      this._fallbackNative(notification);
    }
  },

  /** Native chrome.notifications fallback */
  _fallbackNative(n) {
    try {
      chrome.notifications.create(n.id || `sentinel-${Date.now()}`, {
        type: "basic", iconUrl: "icons/icon48.png",
        title: `Sentinel AI — ${n.title || "Alert"}`,
        message: n.message || "",
        priority: n.severity === "critical" || n.severity === "urgent" ? 2 : 1,
      });
    } catch {}
  },

  /* ══ Factory Methods — one per notification type ══════════════════════ */

  /** 1. PHISHING ATTEMPT DETECTED (CRITICAL) */
  createPhishingAlert(url, riskScore, tabId) {
    return {
      id: this._nextId("phishing"), kind: "phishing",
      title: "Phishing Attempt Detected",
      message: "This website has been identified as a phishing threat. Proceed with extreme caution.",
      severity: "critical", url: String(url || ""),
      riskScore: Number(riskScore || 0), tabId: tabId || null,
      timestamp: Date.now(),
    };
  },

  /** 2. WEEKLY SECURITY SCAN (SCHEDULED) */
  createWeeklyScan() {
    return {
      id: this._nextId("weekly"), kind: "weekly_scan",
      title: "Weekly Security Scan",
      message: "Your weekly Sentinel AI check is due. Scan now to ensure continued protection.",
      severity: "scheduled", timestamp: Date.now(),
    };
  },

  /** 3. SAFE DOWNLOAD (SAFE) — shown AFTER Scan Complete */
  createDownloadScanning(filename, downloadId) {
    return {
      id: this._nextId("scan-start"), kind: "download_scanning",
      title: "Download Scanning",
      message: `Scanning ${filename} before release to your device.`,
      severity: "info", filename: String(filename || "file"),
      downloadId: downloadId || null, timestamp: Date.now(),
    };
  },

  /** 4. SAFE DOWNLOAD (SAFE) — shown AFTER Scan Complete */
  createSafeDownload(filename, downloadId) {
    return {
      id: this._nextId("safe-dl"), kind: "safe_download",
      title: "Safe Download",
      message: `Document ${filename} has been verified as safe.`,
      severity: "safe", filename: String(filename || "file"),
      downloadId: downloadId || null, timestamp: Date.now(),
    };
  },

  /** 5. SCAN COMPLETE (JUST NOW) — shown FIRST before Safe Download */
  createScanComplete(filename) {
    return {
      id: this._nextId("scan-done"), kind: "scan_complete",
      title: "Scan Complete",
      message: `${filename} is safe for execution.`,
      severity: "info", filename: String(filename || "file"),
      timestamp: Date.now(),
    };
  },

  /** 6. MALICIOUS FILE BLOCKED (CRITICAL) */
  createMaliciousBlocked(filename, downloadId) {
    return {
      id: this._nextId("malicious"), kind: "malicious_blocked",
      title: "Malicious File Blocked",
      message: `Suspicious activity detected in "${filename}". Quarantined.`,
      severity: "critical", filename: String(filename || "file"),
      downloadId: downloadId || null, timestamp: Date.now(),
    };
  },

  /** 7. THREAT DETECTED (URGENT) */
  createThreatDetected(description, tabId) {
    return {
      id: this._nextId("threat"), kind: "threat_detected",
      title: "Threat Detected",
      message: description || "Suspicious activity blocked in kernel node.",
      severity: "urgent", tabId: tabId || null,
      timestamp: Date.now(),
    };
  },
};
