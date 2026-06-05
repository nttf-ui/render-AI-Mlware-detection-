/**
 * Sentinel AI — Threat Response Engine (Background Module)
 * Emergency response actions: tab isolation, script blocking, exploit mitigation.
 * Loaded via importScripts() in the service worker.
 */

const SentinelThreatResponse = {
  /**
   * Isolate a tab: stop all network, kill scripts, show isolation overlay.
   */
  async isolateTab(tabId) {
    if (!tabId) return false;
    try {
      await chrome.scripting.executeScript({
        target: { tabId },
        func: () => {
          // Immediately stop all loading
          window.stop();

          // Kill timers
          const maxId = setTimeout(() => {}, 0);
          for (let i = 0; i < maxId; i++) {
            clearTimeout(i);
            clearInterval(i);
          }

          // Override network APIs
          window.fetch = () => Promise.reject(new Error("Blocked by Sentinel AI"));
          const OrigXHR = window.XMLHttpRequest;
          window.XMLHttpRequest = function () {
            const xhr = new OrigXHR();
            xhr.open = () => {};
            xhr.send = () => {};
            return xhr;
          };

          // Close WebSockets
          const OrigWS = window.WebSocket;
          window.WebSocket = function () {
            throw new Error("Blocked by Sentinel AI");
          };

          // Show isolation overlay
          const overlay = document.createElement("div");
          overlay.style.cssText =
            "position:fixed;inset:0;background:rgba(10,13,20,0.97);color:#ff4444;" +
            "display:flex;align-items:center;justify-content:center;z-index:2147483647;" +
            "font-family:Inter,-apple-system,sans-serif;flex-direction:column;gap:16px;";
          overlay.innerHTML =
            '<div style="font-size:48px">⚠️</div>' +
            '<div style="font-size:22px;font-weight:700;letter-spacing:1px">TAB ISOLATED</div>' +
            '<div style="font-size:13px;color:#8892a2;max-width:400px;text-align:center;line-height:1.6">' +
            "Sentinel AI has detected suspicious activity and isolated this tab. " +
            "All network connections have been terminated.</div>" +
            '<div style="font-size:11px;color:#4a5060;margin-top:12px">Close this tab to continue browsing safely.</div>';
          document.body.innerHTML = "";
          document.body.appendChild(overlay);
        },
      });
      return true;
    } catch (e) {
      console.warn("[Sentinel AI] Tab isolation failed:", e?.message || e);
      return false;
    }
  },

  /**
   * Handle crypto miner detection: kill the tab's heavy scripts.
   */
  async handleCryptoMiner(tabId) {
    if (!tabId) return;
    try {
      await chrome.scripting.executeScript({
        target: { tabId },
        func: () => {
          // Kill all workers (often used by crypto miners)
          if (window.Worker) {
            const OrigWorker = window.Worker;
            window.Worker = function () {
              throw new Error("Workers blocked by Sentinel AI");
            };
          }
          // Kill WebAssembly (often used by miners)
          if (window.WebAssembly) {
            window.WebAssembly.instantiate = () =>
              Promise.reject(new Error("WASM blocked by Sentinel AI"));
            window.WebAssembly.compile = () =>
              Promise.reject(new Error("WASM blocked by Sentinel AI"));
          }
        },
      });
    } catch {
      // Script injection may fail on restricted pages
    }
  },

  /**
   * Handle script injection detection.
   */
  async handleScriptInjection(tabId, details) {
    // Block the injecting domain via session rules
    if (details?.sourceUrl) {
      try {
        const host = new URL(details.sourceUrl).hostname;
        if (host) {
          await chrome.declarativeNetRequest.updateSessionRules({
            addRules: [
              {
                id: 995000 + (Date.now() % 1000),
                priority: 950,
                action: { type: "block" },
                condition: {
                  requestDomains: [host],
                  resourceTypes: ["script"],
                },
              },
            ],
          });
        }
      } catch {
        // Rule update may fail
      }
    }

    // Show threat notification
    const notification = SentinelNotificationEngine.createThreatDetected(
      `Script injection blocked from ${details?.sourceUrl || "unknown source"}.`,
      tabId
    );
    await SentinelNotificationEngine.dispatch(tabId, notification);
  },

  /**
   * Full emergency response: isolate + notify + quarantine.
   */
  async emergencyResponse(tabId, threatDetails) {
    // 1. Isolate the tab
    await this.isolateTab(tabId);

    // 2. Send urgent notification to other tabs
    const notification = SentinelNotificationEngine.createThreatDetected(
      threatDetails?.message || "Suspicious activity blocked.",
      tabId
    );
    await SentinelNotificationEngine.dispatchToActiveTab(notification);

    // 3. Log the incident
    try {
      await chrome.storage.local.get(["threat_log"], (data) => {
        const log = Array.isArray(data.threat_log) ? data.threat_log : [];
        log.unshift({
          timestamp: Date.now(),
          tabId,
          type: threatDetails?.type || "unknown",
          message: threatDetails?.message || "",
          url: threatDetails?.url || "",
          action: "isolated",
        });
        if (log.length > 100) log.length = 100;
        chrome.storage.local.set({ threat_log: log });
      });
    } catch {
      // Storage may be unavailable
    }
  },
};
