/**
 * Sentinel AI — Quarantine Manager (Background Module)
 * Tracks blocked/quarantined files in chrome.storage.local.
 * Loaded via importScripts() in the service worker.
 */

const QUARANTINE_KEY = "sentinel_quarantine";
const MAX_QUARANTINE_ITEMS = 200;

const SentinelQuarantine = {
  /**
   * Add a file to quarantine.
   */
  async add(item) {
    const data = await chrome.storage.local.get([QUARANTINE_KEY]);
    const list = Array.isArray(data[QUARANTINE_KEY]) ? data[QUARANTINE_KEY] : [];

    const entry = {
      id: `q-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      filename: String(item.filename || "unknown"),
      url: String(item.url || ""),
      label: String(item.label || "malware"),
      risk_score: Number(item.risk_score || 0),
      confidence: Number(item.confidence || 0),
      engine: String(item.engine || "Sentinel AI"),
      warnings: Array.isArray(item.warnings) ? item.warnings : [],
      download_id: item.download_id || null,
      quarantined_at: Date.now(),
      status: "quarantined",
    };

    list.unshift(entry);
    if (list.length > MAX_QUARANTINE_ITEMS) list.length = MAX_QUARANTINE_ITEMS;

    await chrome.storage.local.set({ [QUARANTINE_KEY]: list });
    return entry;
  },

  /**
   * Get the full quarantine list.
   */
  async getAll() {
    const data = await chrome.storage.local.get([QUARANTINE_KEY]);
    return Array.isArray(data[QUARANTINE_KEY]) ? data[QUARANTINE_KEY] : [];
  },

  /**
   * Get a single quarantine entry by ID.
   */
  async getById(id) {
    const list = await this.getAll();
    return list.find((item) => item.id === id) || null;
  },

  /**
   * Remove an entry from quarantine.
   */
  async remove(id) {
    const data = await chrome.storage.local.get([QUARANTINE_KEY]);
    const list = Array.isArray(data[QUARANTINE_KEY]) ? data[QUARANTINE_KEY] : [];
    const filtered = list.filter((item) => item.id !== id);
    await chrome.storage.local.set({ [QUARANTINE_KEY]: filtered });
  },

  /**
   * Clear all quarantined items.
   */
  async clearAll() {
    await chrome.storage.local.set({ [QUARANTINE_KEY]: [] });
  },

  /**
   * Get quarantine statistics.
   */
  async getStats() {
    const list = await this.getAll();
    return {
      total: list.length,
      malware: list.filter((i) => i.label === "malware").length,
      phishing: list.filter((i) => i.label === "phishing").length,
      suspicious: list.filter((i) => i.label === "suspicious").length,
      last_quarantined: list.length > 0 ? list[0].quarantined_at : null,
    };
  },
};
