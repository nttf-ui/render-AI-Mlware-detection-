/**
 * Sentinel AI — API Client (api.js)
 * Shared module used by background, popup, and dashboard pages.
 * All requests target the local FastAPI backend.
 * Covers: Scanning, Auth, Threat Intel, Scan History, Notifications,
 *         Webhooks, Quarantine, Scheduled Scans, Admin, Feedback.
 */

const SENTINEL_API = {
  BASE_URL: "http://127.0.0.1:8000/api/v1",
  TIMEOUT_MS: 8000,
  USER_STATE_KEYS: [
    "threats_blocked", "malware_detected", "suspicious_urls",
    "suspicious_events", "phishing_attempts", "safe_traffic_count",
    "total_scans", "last_scan",
    "ads_blocked_total", "trackers_blocked_total",
    "ads_trackers_blocked", "ad_data_saved_mb", "ad_block_log",
    "scan_history", "activity_daily",
  ],
  AUTH_PROFILE_KEYS: [
    "auth_token", "profile_logged_in", "profile_role",
    "profile_name", "profile_email", "profile_plan",
    "profile_last_login", "profile_user_id", "profile_picture",
  ],

  _userCacheKey(user = {}) {
    const userId = String(user?.id || "").trim();
    if (userId) return `user_state_cache:${userId}`;
    const email = String(user?.email || "").trim().toLowerCase();
    if (email) return `user_state_cache:${email}`;
    return null;
  },

  async _saveSnapshotForCurrentUser() {
    if (typeof chrome === "undefined" || !chrome.storage?.local) return;
    const current = await new Promise((resolve) => {
      chrome.storage.local.get(["profile_user_id", "profile_email", ...this.USER_STATE_KEYS], resolve);
    });
    const cacheKey = this._userCacheKey({
      id: current?.profile_user_id,
      email: current?.profile_email,
    });
    if (!cacheKey) return;

    const snapshot = {};
    for (const key of this.USER_STATE_KEYS) {
      if (Object.prototype.hasOwnProperty.call(current, key)) snapshot[key] = current[key];
    }
    await chrome.storage.local.set({ [cacheKey]: snapshot });
  },

  async _restoreSnapshotForUser(user = {}) {
    if (typeof chrome === "undefined" || !chrome.storage?.local) return;
    const cacheKey = this._userCacheKey(user);
    if (!cacheKey) {
      await chrome.storage.local.remove(this.USER_STATE_KEYS);
      return;
    }
    const stored = await new Promise((resolve) => chrome.storage.local.get([cacheKey], resolve));
    const snapshot = stored?.[cacheKey];
    if (snapshot && typeof snapshot === "object") {
      await chrome.storage.local.set(snapshot);
      return;
    }
    await chrome.storage.local.remove(this.USER_STATE_KEYS);
  },


  _getToken() {
    return new Promise((resolve) => {
      if (typeof chrome === "undefined" || !chrome.storage?.local) {
        resolve(null);
        return;
      }
      chrome.storage.local.get(["auth_token"], (data) => resolve(data.auth_token || null));
    });
  },

  async _fetch(path, options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.TIMEOUT_MS);
    try {
      const res = await fetch(`${this.BASE_URL}${path}`, {
        signal: controller.signal,
        ...options,
      });
      clearTimeout(timer);
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      return await res.json();
    } catch (err) {
      clearTimeout(timer);
      if (err.name === "AbortError") throw new Error("Request timed out");
      throw err;
    }
  },

  async _authFetch(path, options = {}) {
    const token = await this._getToken();
    const headers = { ...(options.headers || {}) };
    if (token) headers["Authorization"] = `Bearer ${token}`;
    return this._fetch(path, { ...options, headers });
  },

  async _persistAuthSession(result, extra = {}) {
    if (!result?.token || typeof chrome === "undefined" || !chrome.storage?.local) return;

    // Save current account state when account switch is detected.
    const prev = await new Promise(r => chrome.storage.local.get(["profile_email", "profile_user_id"], r));
    const newEmail = (result.user?.email || "").toLowerCase();
    const prevEmail = (prev?.profile_email || "").toLowerCase();
    const newUserId = String(result.user?.id || "").trim();
    const prevUserId = String(prev?.profile_user_id || "").trim();

    const switchedUser =
      (prevUserId && newUserId && prevUserId !== newUserId) ||
      (prevEmail && prevEmail !== newEmail);
    if (switchedUser) {
      await this._saveSnapshotForCurrentUser();
    }

    await chrome.storage.local.set({
      auth_token: result.token,
      profile_user_id: result.user?.id || null,
      profile_name: result.user?.name || "User",
      profile_email: result.user?.email || "",
      profile_picture: result.user?.picture || extra.profile_picture || "",
      profile_plan: result.user?.plan || "free",
      profile_role: result.user?.role || "user",
      profile_logged_in: true,
      profile_last_login: new Date().toLocaleString(),
    });
    await this._restoreSnapshotForUser({
      id: result.user?.id,
      email: result.user?.email,
    });
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // SCANNING
  // ═══════════════════════════════════════════════════════════════════════════

  /** Scan a URL for malware / phishing */
  async scanUrl(url) {
    return this._fetch("/scan-url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
  },

  /** Scan raw text (email body, page content) */
  async scanText(text, context = "webpage") {
    return this._fetch("/scan-text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: text.slice(0, 10000), context }),
    });
  },

  /** Scan a file (File object from <input type=file>) */
  async scanFile(file) {
    const fd = new FormData();
    fd.append("file", file);
    const controller = new AbortController();
    // Large files can take significant time to upload + scan.
    const timeoutMs = 30 * 60 * 1000;
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(`${this.BASE_URL}/scan-file`, {
        method: "POST",
        body: fd,
        signal: controller.signal,
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      return await res.json();
    } catch (err) {
      if (err.name === "AbortError") throw new Error("File scan timed out");
      throw err;
    } finally {
      clearTimeout(timer);
    }
  },

  /** Send browser behavior metadata */
  async analyzeBehavior(metadata) {
    return this._fetch("/behavior-analysis", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(metadata),
    });
  },

  /** Sign up a new user */
  async signup(name, email, password) {
    const result = await this._fetch("/auth/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, email, password }),
    });
    await this._persistAuthSession(result);
    await this._restoreUserStats();
    return result;
  },

  /** Log in an existing user */
  async login(email, password) {
    const result = await this._fetch("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    await this._persistAuthSession(result);
    await this._restoreUserStats();
    return result;
  },

  /** Request a password reset email for an existing account */
  async forgotPassword(email) {
    return this._fetch("/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
  },

  /** Reset password using a one-time token from email */
  async resetPassword(token, password) {
    return this._fetch("/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, password }),
    });
  },

  /** Google sign-in with access token (from chrome.identity.getAuthToken) */
  async loginWithGoogle(accessToken, userInfo) {
    const result = await this._fetch("/auth/google", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        access_token: accessToken,
        email: userInfo?.email || "",
        name: userInfo?.name || "",
        picture: userInfo?.picture || "",
      }),
    });
    await this._persistAuthSession(result, { profile_picture: userInfo?.picture || "" });
    await this._restoreUserStats();
    return result;
  },

  /** Get current user profile (requires auth) */
  async getProfile() {
    return this._authFetch("/auth/profile");
  },

  /** Get per-user stats from the server database */
  async getUserStats() {
    return this._authFetch("/auth/user-stats");
  },

  /** After login, fetch user's stats from DB and save to local storage */
  async _restoreUserStats() {
    try {
      if (!chrome.storage?.local) return;

      const [statsResult, historyResult, summaryResult] = await Promise.all([
        this.getUserStats(),
        this.getScanHistory(1, 300, { days: 30 }),
        this.getScanStats(30),
      ]);

      if (statsResult?.status === "ok" && statsResult.stats) {
        await chrome.storage.local.set({
          total_scans: statsResult.stats.total_scans || 0,
          threats_blocked: statsResult.stats.threats_blocked || 0,
          malware_detected: statsResult.stats.malware_detected || 0,
          phishing_attempts: statsResult.stats.phishing_attempts || 0,
          suspicious_urls: statsResult.stats.suspicious_urls || 0,
          safe_traffic_count: statsResult.stats.safe_traffic_count || 0,
        });
      }

      if (historyResult?.status === "ok" && Array.isArray(historyResult.scans)) {
        const localHistory = historyResult.scans.slice(0, 300).map((item) => ({
          url: String(item?.target || "").slice(0, 160),
          label: String(item?.label || "safe").toLowerCase(),
          risk: Number(item?.risk_score || 0),
          timestamp: Number(item?.created_at || Math.floor(Date.now() / 1000)),
        }));
        await chrome.storage.local.set({ scan_history: localHistory });
      }

      if (summaryResult?.status === "ok" && summaryResult.daily && typeof summaryResult.daily === "object") {
        const activityDaily = {};
        for (const [day, value] of Object.entries(summaryResult.daily)) {
          activityDaily[day] = {
            scans: Number(value?.scans || 0),
            safe: Number(value?.safe || 0),
            threat: Number(value?.threat || 0),
            malware: Number(value?.malware || 0),
            phishing: Number(value?.phishing || 0),
            suspicious: Number(value?.suspicious || 0),
            ads: 0,
            trackers: 0,
            data_saved_mb: 0,
          };
        }
        await chrome.storage.local.set({ activity_daily: activityDaily });
      }
    } catch (e) {
      console.warn("[Sentinel] Could not restore user stats from server:", e?.message);
    }
  },

  /** Update user profile (requires auth) */
  async updateProfile(updates) {
    return this._authFetch("/auth/profile", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(updates),
    });
  },

  /** Log out - cache current account state, then clear active session keys */
  async logout() {
    if (typeof chrome !== "undefined" && chrome.storage?.local) {
      // Best-effort sync to backend before local cleanup.
      try {
        const local = await new Promise((resolve) => chrome.storage.local.get(["scan_history"], resolve));
        const scans = Array.isArray(local?.scan_history) ? local.scan_history : [];
        if (scans.length) {
          await this.syncScans(scans);
        }
      } catch (_) {}

      await this._saveSnapshotForCurrentUser();
      await chrome.storage.local.remove([...this.AUTH_PROFILE_KEYS, ...this.USER_STATE_KEYS]);
    }
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // THREAT INTELLIGENCE
  // ═══════════════════════════════════════════════════════════════════════════

  /** Get threat intel for a URL */
  async threatIntelUrl(url) {
    return this._fetch(`/threat-intel/url?url=${encodeURIComponent(url)}`);
  },

  /** Look up a file hash in threat databases */
  async threatIntelHash(hash, filename = "") {
    return this._fetch("/threat-intel/hash", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hash, filename }),
    });
  },

  /** Check threat intel API status */
  async threatIntelStatus() {
    return this._fetch("/threat-intel/status");
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // SCAN HISTORY (SERVER-SIDE DATABASE)
  // ═══════════════════════════════════════════════════════════════════════════

  /** Record a single scan to server database */
  async recordScan(scanData) {
    return this._authFetch("/scans/record", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(scanData),
    });
  },

  /** Bulk sync scan history from extension to server */
  async syncScans(scans) {
    return this._authFetch("/scans/sync", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scans }),
    });
  },

  /** Get paginated scan history from server */
  async getScanHistory(page = 1, limit = 50, filters = {}) {
    const params = new URLSearchParams({ page, limit, ...filters });
    return this._authFetch(`/scans/history?${params}`);
  },

  /** Get aggregated scan statistics */
  async getScanStats(days = 30) {
    return this._authFetch(`/scans/stats?days=${days}`);
  },

  /** Get single scan detail */
  async getScanDetail(scanId) {
    return this._authFetch(`/scans/${scanId}`);
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // MODEL FEEDBACK
  // ═══════════════════════════════════════════════════════════════════════════

  /** Submit model feedback (wrong label correction) */
  async submitFeedback(scanType, inputData, modelLabel, correctLabel, notes = "") {
    return this._fetch("/model-feedback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scan_type: scanType,
        input_data: inputData,
        model_label: modelLabel,
        correct_label: correctLabel,
        notes,
      }),
    });
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // NOTIFICATIONS & ALERTS
  // ═══════════════════════════════════════════════════════════════════════════

  /** Get notification settings */
  async getNotificationSettings() {
    return this._authFetch("/notifications/settings");
  },

  /** Update notification settings */
  async updateNotificationSettings(settings) {
    return this._authFetch("/notifications/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(settings),
    });
  },

  /** Get user's alerts */
  async getAlerts(page = 1, unreadOnly = false) {
    return this._authFetch(`/notifications/alerts?page=${page}&unread_only=${unreadOnly}`);
  },

  /** Mark alert as read */
  async markAlertRead(alertId) {
    return this._authFetch(`/notifications/alerts/${alertId}/read`, { method: "PUT" });
  },

  /** Mark all alerts as read */
  async markAllAlertsRead() {
    return this._authFetch("/notifications/alerts/read-all", { method: "POST" });
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // WEBHOOKS
  // ═══════════════════════════════════════════════════════════════════════════

  /** List webhooks */
  async getWebhooks() {
    return this._authFetch("/webhooks");
  },

  /** Create webhook */
  async createWebhook(name, url, events = ["malware", "phishing"]) {
    return this._authFetch("/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, url, events }),
    });
  },

  /** Delete webhook */
  async deleteWebhook(webhookId) {
    return this._authFetch(`/webhooks/${webhookId}`, { method: "DELETE" });
  },

  /** Test webhook */
  async testWebhook(webhookId) {
    return this._authFetch(`/webhooks/${webhookId}/test`, { method: "POST" });
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // QUARANTINE
  // ═══════════════════════════════════════════════════════════════════════════

  /** List quarantined files */
  async getQuarantine() {
    return this._fetch("/quarantine");
  },

  /** Add file to quarantine */
  async quarantineFile(file) {
    const fd = new FormData();
    fd.append("file", file);
    return this._fetch("/quarantine/add", { method: "POST", body: fd });
  },

  /** Restore quarantined file */
  async restoreQuarantine(itemId) {
    return this._fetch(`/quarantine/${itemId}/restore`, { method: "POST" });
  },

  /** Delete quarantined file */
  async deleteQuarantine(itemId) {
    return this._fetch(`/quarantine/${itemId}`, { method: "DELETE" });
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // SCHEDULED SCANS
  // ═══════════════════════════════════════════════════════════════════════════

  /** Trigger scheduled scan */
  async triggerScheduledScan(urls = [], rescanHistoryHours = 0) {
    return this._fetch("/scheduled/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urls, rescan_history_hours: rescanHistoryHours }),
    });
  },

  /** Get scheduler status */
  async getSchedulerStatus() {
    return this._fetch("/scheduled/status");
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // ADMIN DASHBOARD (requires admin role)
  // ═══════════════════════════════════════════════════════════════════════════

  /** Get admin dashboard stats */
  async adminDashboard() {
    return this._authFetch("/admin/dashboard");
  },

  /** List all users (admin) */
  async adminListUsers(page = 1) {
    return this._authFetch(`/admin/users?page=${page}`);
  },

  /** Get user detail (admin) */
  async adminGetUser(userId) {
    return this._authFetch(`/admin/users/${userId}`);
  },

  /** Update user (admin) */
  async adminUpdateUser(userId, updates) {
    return this._authFetch(`/admin/users/${userId}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(updates),
    });
  },

  /** Get all alerts (admin) */
  async adminListAlerts(page = 1) {
    return this._authFetch(`/admin/alerts?page=${page}`);
  },

  /** Get pending feedback (admin) */
  async adminListFeedback() {
    return this._authFetch("/admin/feedback");
  },

  /** Trigger model retraining (admin) */
  async adminRetrain() {
    return this._authFetch("/admin/retrain", { method: "POST" });
  },

  /** Get quarantined files (admin) */
  async adminListQuarantine() {
    return this._authFetch("/admin/quarantine");
  },

  // ═══════════════════════════════════════════════════════════════════════════
  // UTILITIES
  // ═══════════════════════════════════════════════════════════════════════════

  /** Health check — returns true if backend is reachable */
  async ping() {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2000);
    try {
      const res = await fetch("http://127.0.0.1:8000/health", { signal: controller.signal });
      return res.ok;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  },
};
