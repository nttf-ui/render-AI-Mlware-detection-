/**
 * Sentinel AI — Weekly Scheduler (Background Module)
 * Manages the weekly security scan reminder alarm.
 * Loaded via importScripts() in the service worker.
 */

const WEEKLY_ALARM_NAME = "sentinel-weekly-scan";
const WEEKLY_INTERVAL_MINUTES = 7 * 24 * 60; // 7 days
const WEEKLY_DELAY_ALARM = "sentinel-weekly-delayed";
const WEEKLY_DELAY_MINUTES = 24 * 60; // 24 hours

const SentinelWeeklyScheduler = {
  /**
   * Initialize the weekly scan alarm on extension install.
   * Prefers scheduling on Saturday at 10:00 AM local time.
   */
  async init() {
    if (!chrome.alarms) return;
    const existing = await chrome.alarms.get(WEEKLY_ALARM_NAME);
    if (existing) return; // Already scheduled

    // Calculate next Saturday 10 AM
    const now = new Date();
    const daysUntilSat = (6 - now.getDay() + 7) % 7 || 7;
    const nextSat = new Date(now);
    nextSat.setDate(now.getDate() + daysUntilSat);
    nextSat.setHours(10, 0, 0, 0);

    // If that's more than 7 days away (shouldn't happen), use 7 days from now
    const scheduledTime = nextSat.getTime() > now.getTime() + WEEKLY_INTERVAL_MINUTES * 60 * 1000
      ? now.getTime() + WEEKLY_INTERVAL_MINUTES * 60 * 1000
      : nextSat.getTime();

    chrome.alarms.create(WEEKLY_ALARM_NAME, {
      when: scheduledTime,
      periodInMinutes: WEEKLY_INTERVAL_MINUTES,
    });

    // Record install time for reference
    await chrome.storage.local.set({
      weekly_scan_installed: Date.now(),
      weekly_scan_next: scheduledTime,
    });

    console.log(
      "[Sentinel AI] Weekly scan scheduled for:",
      new Date(scheduledTime).toLocaleString()
    );
  },

  /**
   * Handle the weekly alarm firing.
   * Shows the "Weekly Security Scan" notification.
   */
  async handleAlarm(alarmName) {
    if (alarmName !== WEEKLY_ALARM_NAME && alarmName !== WEEKLY_DELAY_ALARM) return false;

    // Clear any pending delay alarm
    if (alarmName === WEEKLY_DELAY_ALARM) {
      try { await chrome.alarms.clear(WEEKLY_DELAY_ALARM); } catch {}
    }

    const settings = await chrome.storage.local.get(["weekly_reports_enabled"]);
    if (settings.weekly_reports_enabled === false) return true;

    // Update next scan time
    await chrome.storage.local.set({
      weekly_scan_last: Date.now(),
      weekly_scan_next: Date.now() + WEEKLY_INTERVAL_MINUTES * 60 * 1000,
    });

    const notification = SentinelNotificationEngine.createWeeklyScan();
    await SentinelNotificationEngine.dispatchToActiveTab(notification);
    return true;
  },

  /**
   * Handle the "LATER" button — delay 24 hours.
   */
  async delayWeeklyScan() {
    if (!chrome.alarms) return;
    const delayTime = Date.now() + WEEKLY_DELAY_MINUTES * 60 * 1000;
    chrome.alarms.create(WEEKLY_DELAY_ALARM, { when: delayTime });
    await chrome.storage.local.set({ weekly_scan_next: delayTime });
    console.log("[Sentinel AI] Weekly scan delayed 24h to:", new Date(delayTime).toLocaleString());
  },

  /**
   * Handle the "SCAN NOW" button.
   * Opens scan console and auto-starts Full System Scan there.
   */
  async runWeeklyScan() {
    try {
      await chrome.storage.local.set({
        weekly_scan_last: Date.now(),
        weekly_scan_requested_at: Date.now(),
      });
      const url = chrome.runtime.getURL("scan.html?autoFullScan=1&weekly=1");
      await chrome.tabs.create({ url, active: true });
    } catch {}
  },
};
