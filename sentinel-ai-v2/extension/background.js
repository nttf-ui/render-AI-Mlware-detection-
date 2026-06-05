/**
 * Sentinel AI - Background Service Worker
 * URL scanning, behavior checks, ad/tracker blocking, and telemetry.
 */

/* ── Import Notification System Modules ─────────────────────────────── */
try {
  importScripts(
    'notificationEngine.js',
    'phishingProtection.js',
    'weeklyScheduler.js',
    'downloadScanner.js',
    'quarantineManager.js',
    'threatResponseEngine.js'
  );
  console.log('[Sentinel AI] Notification system modules loaded.');
} catch (e) {
  console.warn('[Sentinel AI] Module import failed:', e?.message || e);
}

const API_BASE = "http://127.0.0.1:8000/api/v1";
const TIMEOUT_MS = 6000;
const DOWNLOAD_SCAN_TIMEOUT_MS = 5 * 60 * 1000;
const OAUTH_GOOGLE_CLIENT_ID = "124810329714-i1t5sdp5rdst81r1bg4avaumcabk6arm.apps.googleusercontent.com";

const EMERGENCY_RULE_ID = 990001;
const AD_RULE_ID_START = 991000;
const TRACKER_RULE_ID_START = 992000;
const YOUTUBE_RULE_ID_START = 993000;
const THREAT_RULE_ID_START = 994000;
const MAX_SESSION_THREAT_RULES = 250;
const STATIC_RULE_ID_START = 20000;
const STATIC_RULE_ID_END = 24999;
const SUSPICIOUS_GRACE_MS = 105 * 1000;
const SUSPICIOUS_BLOCK_ALARM_PREFIX = "sentinel-suspicious-block:";

const AD_FILTERS = [
  // Google / DoubleClick
  "||doubleclick.net^",
  "||googlesyndication.com^",
  "||googlesyndication-cn.com^",
  "||googleadservices.com^",
  "||adservice.google.com^",
  "||ads.youtube.com^",
  "||pagead2.googlesyndication.com^",
  "||tpc.googlesyndication.com^",
  "||securepubads.g.doubleclick.net^",
  "||googleads.g.doubleclick.net^",
  "||googletagservices.com^",
  "||imasdk.googleapis.com^",
  "||partner.googleadservices.com^",
  "||fundingchoicesmessages.google.com^",
  // Major SSPs / Exchanges
  "||adnxs.com^",
  "||pubmatic.com^",
  "||openx.net^",
  "||yieldmo.com^",
  "||amazon-adsystem.com^",
  "||rubiconproject.com^",
  "||casalemedia.com^",
  "||contextweb.com^",
  "||smartadserver.com^",
  "||33across.com^",
  "||indexexchange.com^",
  "||sharethrough.com^",
  // Ad networks
  "||media.net^",
  "||revcontent.com^",
  "||mgid.com^",
  "||propellerads.com^",
  "||popads.net^",
  "||popcash.net^",
  "||juicyads.com^",
  "||exoclick.com^",
  "||trafficjunky.com^",
  "||clickadu.com^",
  "||hilltopads.com^",
  "||adsterra.com^",
  "||adform.net^",
  "||adroll.com^",
  "||adsafeprotected.com^",
  "||advertising.com^",
  "||lijit.com^",
  "||sovrn.com^",
  "||spotxchange.com^",
  "||springserve.com^",
  "||teads.tv^",
  "||undertone.com^",
  "||zergnet.com^",
  "||bidswitch.net^",
  "||bidswitch.com^",
  // Malvertising / Suspicious ad networks
  "||adf.ly^",
  "||sh.st^",
  "||linkbucks.com^",
  "||adbull.com^",
  "||adcash.com^",
  "||ad-maven.com^",
  "||admaven.com^",
  "||revenuehits.com^",
  "||yllix.com^",
  // Social ads
  "||ads.linkedin.com^",
  "||ads.twitter.com^",
  "||ads-api.twitter.com^",
  "||an.facebook.com^",
  "||ads.tiktok.com^",
  // Misc
  "||moatads.com^",
  "||serving-sys.com^",
  "||smaato.net^",
  "||unity3d.com/ads^",
  "||adcolony.com^",
  "||mopub.com^",
  "||chartboost.com^",
  "||inmobi.com^",
];

const TRACKER_FILTERS = [
  // Google trackers
  "||googletagmanager.com^",
  "||google-analytics.com^",
  "||analytics.google.com^",
  "||tagmanager.google.com^",
  // Facebook / Meta
  "||connect.facebook.net^",
  "||pixel.facebook.com^",
  "||facebook.net/tr^",
  // Other social
  "||analytics.yahoo.com^",
  "||analytics.tiktok.com^",
  "||analytics.twitter.com^",
  "||snap.licdn.com^",
  "||px.ads.linkedin.com^",
  // Content recommendation (tracking-heavy)
  "||scorecardresearch.com^",
  "||taboola.com^",
  "||outbrain.com^",
  "||criteo.com^",
  // Session replay / UX analytics
  "||hotjar.com^",
  "||fullstory.com^",
  "||mouseflow.com^",
  "||inspectlet.com^",
  "||luckyorange.com^",
  "||clarity.ms^",
  "||smartlook.com^",
  "||logrocket.com^",
  // Analytics platforms
  "||segment.io^",
  "||segment.com^",
  "||mixpanel.com^",
  "||amplitude.com^",
  "||heapanalytics.com^",
  "||kissmetrics.com^",
  "||pendo.io^",
  // APM / Error tracking (often tracks users)
  "||newrelic.com^",
  "||nr-data.net^",
  "||sentry.io^",
  "||bugsnag.com^",
  // Fingerprinting / Bot detection
  "||fingerprintjs.com^",
  "||cdn.fpjs.io^",
  "||datadome.co^",
  "||perimeterx.net^",
  "||arkoselabs.com^",
  // Data brokers / Beacons
  "||demdex.net^",
  "||omtrdc.net^",
  "||2o7.net^",
  "||bluekai.com^",
  "||krxd.net^",
  "||exelator.com^",
  "||quantserve.com^",
  "||adsrvr.org^",
  "||agkn.com^",
  // Push notification trackers
  "||onesignal.com^",
  "||pushwoosh.com^",
  "||cleverpush.com^",
];

const YOUTUBE_STRICT_FILTERS = [
  "||youtube.com/pagead/",
  "||youtube.com/api/stats/ads",
  "||youtube.com/api/stats/atr",
  "||youtube.com/ptracking",
  "||youtube.com/get_midroll_info",
  "|https://www.youtube.com/get_video_info?*adformat=*",
  "|https://m.youtube.com/get_video_info?*adformat=*",
  "||youtube.com/youtubei/v1/player/ad_break",
  "||youtubei.googleapis.com/youtubei/v1/player/ad_break",
  "||youtube.com/youtubei/v1/player?*adSignals*",
  "||youtubei.googleapis.com/youtubei/v1/player?*adSignals*",
  "||youtube.com/youtubei/v1/next?*adformat*",
  "||youtubei.googleapis.com/youtubei/v1/next?*adformat*",
  "||youtube.com/youtubei/v1/next?*ad_type*",
  "||youtubei.googleapis.com/youtubei/v1/next?*ad_type*",
  "||youtube.com/youtubei/v1/next?*ad_break*",
  "||youtubei.googleapis.com/youtubei/v1/next?*ad_break*",
  "||youtube.com/youtubei/v1/log_event?*adformat*",
  "||youtubei.googleapis.com/youtubei/v1/log_event?*adformat*",
  "||youtube.com/youtubei/v1/log_event?*ad_type*",
  "||youtubei.googleapis.com/youtubei/v1/log_event?*ad_type*",
  "||youtube.com/api/stats/watchtime?*adformat*",
  "||youtube.com/pagead/interaction/",
  "||youtube.com/api/stats/qoe?*adformat*",
  "||youtube.com/csi_204?*ad_cpn*",
  "||youtube.com/generate_204?*adformat*",
  "||yt3.ggpht.com/*/ad_*",
  "||googlevideo.com/videoplayback?*ctier=L*",
  "||googlevideo.com/videoplayback?*adformat=*",
  "||googlevideo.com/videoplayback?*ad_type=*",
  "||googlevideo.com/videoplayback?*oad=*",
  "||googlevideo.com/videoplayback?*ad_preroll=*",
  "||googlevideo.com/videoplayback?*mime=video/mp4*ctier=L*",
  "||youtubei.googleapis.com/youtubei/v1/log_event?*ad_break*",
  "||youtube.com/youtubei/v1/log_event?*ad_break*",
  "||doubleclick.net/pagead/*",
  "||googleads.g.doubleclick.net/*",
];

const YOUTUBE_STRICT_REGEX_FILTERS = [
  "^https?:\\/\\/[^/]*googlevideo\\.com\\/videoplayback[^#]*[?&]ctier=L(?:[&#]|$)",
  "^https?:\\/\\/[^/]*googlevideo\\.com\\/videoplayback[^#]*[?&]adformat=[^&#]*(?:[&#]|$)",
  "^https?:\\/\\/[^/]*googlevideo\\.com\\/videoplayback[^#]*[?&]ad_type=[^&#]*(?:[&#]|$)",
  "^https?:\\/\\/[^/]*googlevideo\\.com\\/videoplayback[^#]*[?&]oad=[^&#]*(?:[&#]|$)",
  "^https?:\\/\\/[^/]*youtube(?:i)?(?:\\.googleapis)?\\.com\\/[^#]*(?:pagead|ad_break|get_midroll_info|api\\/stats\\/ads)",
];

const AD_MATCH = [
  /doubleclick\.net/i,
  /googlesyndication\.com/i,
  /googlesyndication-cn\.com/i,
  /googleadservices\.com/i,
  /adservice\.google\.com/i,
  /ads\.youtube\.com/i,
  /pagead2\.googlesyndication/i,
  /adnxs\.com/i,
  /pubmatic\.com/i,
  /openx\.net/i,
  /yieldmo\.com/i,
  /amazon-adsystem\.com/i,
  /rubiconproject\.com/i,
  /casalemedia\.com/i,
  /smartadserver\.com/i,
  /indexexchange\.com/i,
  /sharethrough\.com/i,
  /media\.net/i,
  /revcontent\.com/i,
  /mgid\.com/i,
  /propellerads\.com/i,
  /popads\.net/i,
  /popcash\.net/i,
  /exoclick\.com/i,
  /trafficjunky\.com/i,
  /clickadu\.com/i,
  /adsterra\.com/i,
  /bidswitch\.(net|com)/i,
  /adf\.ly/i,
  /adcash\.com/i,
  /ad-?maven\.com/i,
  /revenuehits\.com/i,
  /ads\.linkedin\.com/i,
  /ads\.twitter\.com/i,
  /an\.facebook\.com/i,
  /ads\.tiktok\.com/i,
  /imasdk\.googleapis\.com/i,
  /securepubads\.g\.doubleclick\.net/i,
  /googleads\.g\.doubleclick\.net/i,
  /gampad\/ads/i,
  /\/pagead\//i,
  /\/ads?[\/_.-]/i,
  /[?&](?:adformat|ad_type|adunit|adslot|ad_id|adurl)=/i,
  /moatads\.com/i,
  /serving-sys\.com/i,
  /smaato\.net/i,
  /adcolony\.com/i,
  /chartboost\.com/i,
  /inmobi\.com/i,
];

const TRACKER_MATCH = [
  /googletagmanager\.com/i,
  /google-analytics\.com/i,
  /analytics\.google\.com/i,
  /tagmanager\.google\.com/i,
  /connect\.facebook\.net/i,
  /pixel\.facebook\.com/i,
  /analytics\.yahoo\.com/i,
  /analytics\.tiktok\.com/i,
  /analytics\.twitter\.com/i,
  /snap\.licdn\.com/i,
  /scorecardresearch\.com/i,
  /taboola\.com/i,
  /outbrain\.com/i,
  /criteo\.com/i,
  /hotjar\.com/i,
  /fullstory\.com/i,
  /mouseflow\.com/i,
  /inspectlet\.com/i,
  /clarity\.ms/i,
  /smartlook\.com/i,
  /logrocket\.com/i,
  /segment\.(io|com)/i,
  /mixpanel\.com/i,
  /amplitude\.com/i,
  /heapanalytics\.com/i,
  /pendo\.io/i,
  /newrelic\.com/i,
  /nr-data\.net/i,
  /sentry\.io/i,
  /fingerprintjs\.com/i,
  /cdn\.fpjs\.io/i,
  /datadome\.co/i,
  /perimeterx\.net/i,
  /demdex\.net/i,
  /omtrdc\.net/i,
  /bluekai\.com/i,
  /krxd\.net/i,
  /exelator\.com/i,
  /quantserve\.com/i,
  /adsrvr\.org/i,
  /onesignal\.com/i,
  /beacon/i,
  /\/collect\?/i,
  /\/analytics[\/_.-]/i,
];

const YOUTUBE_STRICT_MATCH = [
  /youtube\.com\/pagead\//i,
  /youtube\.com\/api\/stats\/ads/i,
  /youtube\.com\/api\/stats\/atr/i,
  /youtube\.com\/ptracking/i,
  /youtube\.com\/get_midroll_info/i,
  /youtube\.com\/get_video_info.*adformat=/i,
  /youtube\.com\/youtubei\/v1\/player\/ad_break/i,
  /youtubei\.googleapis\.com\/youtubei\/v1\/player\/ad_break/i,
  /youtube\.com\/youtubei\/v1\/player.*adSignals/i,
  /youtubei\.googleapis\.com\/youtubei\/v1\/player.*adSignals/i,
  /youtube\.com\/youtubei\/v1\/next.*(?:\?|&)(?:adformat|ad_type|ad_break)=/i,
  /youtubei\.googleapis\.com\/youtubei\/v1\/next.*(?:\?|&)(?:adformat|ad_type|ad_break)=/i,
  /googlevideo\.com\/videoplayback.*(?:\?|&)ctier=L(?:&|$)/i,
  /googlevideo\.com\/videoplayback.*(?:\?|&)adformat=[^&]*/i,
  /googlevideo\.com\/videoplayback.*(?:\?|&)ad_type=[^&]*/i,
  /googlevideo\.com\/videoplayback.*(?:\?|&)oad=[^&]*/i,
  /googlevideo\.com\/videoplayback.*(?:\?|&)ad_preroll=[^&]*/i,
];

const DANGEROUS_DOWNLOAD_EXTENSIONS = new Set([
  ".exe",
  ".msi",
  ".dll",
  ".scr",
  ".bat",
  ".cmd",
  ".ps1",
  ".vbs",
  ".js",
  ".jar",
  ".apk",
  ".com",
  ".pif",
]);

const SUSPICIOUS_DOWNLOAD_EXTENSIONS = new Set([
  ".zip",
  ".rar",
  ".7z",
  ".iso",
  ".img",
  ".dmg",
  ".pkg",
  ".docm",
  ".xlsm",
  ".pptm",
  ".html",
  ".hta",
]);

const urlCache = new Map();
const hostCache = new Map();
const inFlightUrlScans = new Map();
const CACHE_TTL = 5 * 60 * 1000;
const HOST_CACHE_TTL = 2 * 60 * 1000;
const tabBehavior = new Map();
const adRequestCache = new Map();
const AD_REQUEST_TTL = 30 * 1000;
const downloadScanCache = new Map();
const downloadVerdictCache = new Map();
const downloadStartNotifCache = new Map();
const processedDownloadIds = new Map();
const navigationScanCache = new Map();
const suspiciousNotificationCache = new Map();
const sessionThreatRules = new Map();
// Single-use per-tab bypass tokens set by the blocked page "Continue" button.
// Key: "tabId:hostname" — deleted immediately after the one allowed navigation.
const bypassSet = new Set();
let nextThreatRuleId = THREAT_RULE_ID_START;

function freshCounters() {
  return {
    tab_opens_per_min: 0,
    redirects_per_min: 0,
    form_submits_per_min: 0,
    clipboard_accesses: 0,
    new_windows_opened: 0,
    download_attempts: 0,
    external_script_loads: 0,
    iframe_count: 0,
    crypto_api_calls: 0,
    websocket_connections: 0,
    local_storage_writes: 0,
    geolocation_requests: 0,
    window_start: Date.now(),
  };
}

function defaultState() {
  return {
    protection_enabled: true,
    real_time_scan: true,
    live_monitoring: true,
    malware_protection: true,
    phishing_protection: true,
    script_blocking: true,
    web_protection: true,
    download_protection: true,
    download_pause_until_safe: true,
    block_threats: true,
    block_suspicious: true,
    emergency_lockdown: false,
    ad_block_enabled: true,
    tracker_block_enabled: true,
    popup_block_enabled: true,
    youtube_strict_blocking: true,
    domain_policy_allowlist: [],
    domain_policy_blocklist: [],
    threat_alerts_enabled: true,
    notif_download_scanning_enabled: true,
    notif_phishing_alert_enabled: true,
    notif_malicious_blocked_enabled: true,
    notif_scan_complete_enabled: true,
    notif_safe_download_enabled: true,
    notif_threat_detected_enabled: true,
    notif_weekly_scan_enabled: true,
    weekly_reports_enabled: true,

    threats_blocked: 0,
    malware_detected: 0,
    suspicious_urls: 0,
    suspicious_events: 0,
    phishing_attempts: 0,
    ads_blocked_total: 0,
    trackers_blocked_total: 0,
    ads_trackers_blocked: 0,
    ad_data_saved_mb: 0,
    ad_block_log: [],
    safe_traffic_count: 0,
    total_scans: 0,
    scan_history: [],
    activity_daily: {},
    last_scan: Date.now(),
  };
}

const STATE_KEYS = Object.keys(defaultState());

function dayKey(tsMs = Date.now()) {
  return new Date(tsMs).toISOString().slice(0, 10);
}

function ensureDaily(activityDaily, key) {
  if (!activityDaily[key]) {
    activityDaily[key] = {
      scans: 0,
      safe: 0,
      threat: 0,
      malware: 0,
      phishing: 0,
      suspicious: 0,
      ads: 0,
      trackers: 0,
      data_saved_mb: 0,
    };
  }
  return activityDaily[key];
}

function trimDaily(activityDaily, keepDays = 30) {
  const keys = Object.keys(activityDaily).sort();
  if (keys.length <= keepDays) return;
  const toDrop = keys.slice(0, keys.length - keepDays);
  for (const key of toDrop) delete activityDaily[key];
}

function isScannable(url) {
  if (!url || typeof url !== "string") return false;
  // STRICT: Only scan real web URLs — never local files, internal pages, or data URIs
  if (!url.startsWith("http://") && !url.startsWith("https://")) return false;
  // Reject browser-internal URLs that start with http but aren't real web pages
  if (url.startsWith("chrome://") || url.startsWith("chrome-extension://")) return false;
  if (url.startsWith("edge://") || url.startsWith("about:")) return false;
  if (url.startsWith("data:") || url.startsWith("blob:")) return false;
  if (url.startsWith("moz-extension://") || url.startsWith("ms-browser-extension://")) return false;
  // Reject localhost/127.0.0.1 backend URLs (our own API)
  try {
    const host = new URL(url).hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host === "[::1]") return false;
  } catch { return false; }
  return true;
}

function isHttpUrl(url) {
  return !!url && (url.startsWith("http://") || url.startsWith("https://"));
}

function hostOfUrl(url) {
  try {
    return new URL(String(url || "")).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function isThreat(label) {
  return label === "malware" || label === "phishing";
}

function normalizePolicyPatterns(value) {
  if (Array.isArray(value)) {
    return value.map((item) => String(item || "").trim().toLowerCase()).filter(Boolean);
  }
  return String(value || "")
    .split(/\r?\n|,/)
    .map((item) => String(item || "").trim().toLowerCase())
    .filter(Boolean);
}

function policyHostFromUrl(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function domainMatchesPolicy(hostname, pattern) {
  const host = String(hostname || "").toLowerCase();
  let rule = String(pattern || "").trim().toLowerCase();
  if (!host || !rule) return false;
  rule = rule.replace(/^\[block\]\s*/, "").replace(/\s*\[block\]$/, "");
  rule = rule.replace(/^https?:\/\//, "").split("/")[0];
  if (!rule) return false;
  if (rule.startsWith("*.")) {
    const suffix = rule.slice(2);
    return host === suffix || host.endsWith(`.${suffix}`);
  }
  return host === rule || host.endsWith(`.${rule}`);
}

function findDomainPolicy(url, settings = {}) {
  const host = policyHostFromUrl(url);
  const blocklist = normalizePolicyPatterns(settings.domain_policy_blocklist);
  const allowlist = normalizePolicyPatterns(settings.domain_policy_allowlist);
  const blockedBy = blocklist.find((pattern) => domainMatchesPolicy(host, pattern));
  if (blockedBy) return { action: "block", pattern: blockedBy };
  const allowedBy = allowlist.find((pattern) => domainMatchesPolicy(host, pattern));
  if (allowedBy) return { action: "allow", pattern: allowedBy };
  return { action: "scan", pattern: "" };
}

function matchByRegex(url, list) {
  return list.some((regex) => regex.test(url));
}

function severityScore(label) {
  return {
    safe: 0,
    suspicious: 1,
    phishing: 2,
    malware: 3,
  }[String(label || "").toLowerCase()] ?? 1;
}

function downloadExtensionFromName(filename) {
  const value = String(filename || "").trim().toLowerCase();
  const lastSlash = Math.max(value.lastIndexOf("/"), value.lastIndexOf("\\"));
  const base = lastSlash >= 0 ? value.slice(lastSlash + 1) : value;
  const idx = base.lastIndexOf(".");
  if (idx < 0) return "";
  return base.slice(idx);
}

function evaluateDownloadByFilename(filename) {
  const ext = downloadExtensionFromName(filename);
  if (!ext) return null;

  const timestamp = Math.floor(Date.now() / 1000);
  if (DANGEROUS_DOWNLOAD_EXTENSIONS.has(ext)) {
    return {
      label: "suspicious",
      confidence: 0.74,
      risk_score: 46,
      warnings: [`Executable or installer format detected (${ext}); full file scan is recommended before opening.`],
      engine: "Sentinel AI Download Shield",
      timestamp,
    };
  }

  if (SUSPICIOUS_DOWNLOAD_EXTENSIONS.has(ext)) {
    return {
      label: "suspicious",
      confidence: 0.68,
      risk_score: 28,
      warnings: [`Container or macro-capable format detected (${ext}); scan the completed file before opening if the source is unknown.`],
      engine: "Sentinel AI Download Shield",
      timestamp,
    };
  }

  return null;
}

function mergeAssessmentResults(primary, secondary) {
  if (!primary && !secondary) return null;
  if (!primary) return secondary;
  if (!secondary) return primary;

  const primaryLabel = String(primary.label || "suspicious").toLowerCase();
  const secondaryLabel = String(secondary.label || "suspicious").toLowerCase();
  const chosen = severityScore(primaryLabel) >= severityScore(secondaryLabel) ? primary : secondary;

  const warnings = [
    ...(Array.isArray(primary.warnings) ? primary.warnings : []),
    ...(Array.isArray(secondary.warnings) ? secondary.warnings : []),
  ];
  const mergedWarnings = Array.from(new Set(warnings.map((w) => String(w || "").trim()).filter(Boolean)));

  return {
    ...chosen,
    risk_score: Math.max(Number(primary.risk_score || 0), Number(secondary.risk_score || 0)),
    confidence: Math.max(Number(primary.confidence || 0), Number(secondary.confidence || 0)),
    warnings: mergedWarnings,
    timestamp: Math.floor(Date.now() / 1000),
    engine: chosen.engine || "Sentinel AI v3.0.0",
  };
}

function shouldBlockDownload(result, settings) {
  const label = String(result?.label || "").toLowerCase();
  const riskScore = Number(result?.risk_score || 0);
  if (settings.block_threats === false) return false;
  if (label === "malware") return settings.malware_protection !== false;
  if (label === "phishing") return settings.phishing_protection !== false;
  if (label === "suspicious") return settings.block_suspicious !== false && riskScore >= 65;
  return false;
}

function shouldBlockUrlResult(result, settings = {}) {
  const label = String(result?.label || "").toLowerCase();
  if (label === "malware") {
    return settings.block_threats !== false && settings.malware_protection !== false;
  }
  if (label === "phishing") {
    return settings.block_threats !== false && settings.phishing_protection !== false;
  }
  if (label === "suspicious") {
    return false;
  }
  return false;
}

async function notifyThreat({ label, riskScore, target, kind = "URL" }) {
  const cfg = await chrome.storage.local.get([
    "protection_enabled",
    "threat_alerts_enabled",
    "notif_malicious_blocked_enabled",
    "notif_download_scanning_enabled",
    "notif_threat_detected_enabled",
  ]);
  if (cfg.protection_enabled === false) return;
  const kindLower = String(kind || "").toLowerCase();
  if (kindLower.includes("download blocked") && cfg.notif_malicious_blocked_enabled === false) return;
  if (kindLower.includes("download scanning") && cfg.notif_download_scanning_enabled === false) return;
  if (cfg.notif_threat_detected_enabled === false) return;
  if (cfg.threat_alerts_enabled === false) return;
  try {
    await chrome.notifications.create({
      type: "basic",
      iconUrl: "icons/icon48.png",
      title: `Sentinel AI - ${kind} ${String(label || "THREAT").toUpperCase()} Detected`,
      message: `Risk ${Number(riskScore || 0).toFixed(1)}/100\n${String(target || "").slice(0, 80)}`,
      priority: 2,
    });
  } catch {
    // Notifications can be unavailable in some extension contexts.
  }
}

async function notifySuspiciousGrace({ url, riskScore, tabId }) {
  const cfg = await chrome.storage.local.get([
    "protection_enabled",
    "threat_alerts_enabled",
    "notif_threat_detected_enabled",
  ]);
  if (cfg.protection_enabled === false) return;
  if (cfg.notif_threat_detected_enabled === false) return;
  if (cfg.threat_alerts_enabled === false) return;
  const host = hostOfUrl(url) || String(url || "").slice(0, 80);
  const key = `${tabId || "history"}:${host}`;
  const now = Date.now();
  const previous = suspiciousNotificationCache.get(key) || 0;
  if (now - previous < 30000) return;
  suspiciousNotificationCache.set(key, now);

  try {
    await chrome.notifications.create(`sentinel-suspicious-${now}`, {
      type: "basic",
      iconUrl: "icons/icon48.png",
      title: "Sentinel AI - Suspicious Website",
      message:
        `${host} is suspicious (risk ${Number(riskScore || 0).toFixed(1)}/100).\n` +
        "You may continue briefly, but Sentinel AI will block it if you stay.",
      priority: 1,
    });
  } catch {
    // Notifications can be unavailable in some extension contexts.
  }
}

function suspiciousAlarmName(tabId, url) {
  return `${SUSPICIOUS_BLOCK_ALARM_PREFIX}${tabId}:${encodeURIComponent(String(url || "").slice(0, 500))}`;
}

async function clearSuspiciousBlockForTab(tabId) {
  if (!tabId || !chrome.alarms?.getAll) return;
  const prefix = `${SUSPICIOUS_BLOCK_ALARM_PREFIX}${tabId}:`;
  try {
    const alarms = await chrome.alarms.getAll();
    const alarmNames = alarms
      .filter((alarm) => String(alarm.name || "").startsWith(prefix))
      .map((alarm) => alarm.name);
    await Promise.all(
      alarmNames.map((alarmName) => chrome.alarms.clear(alarmName))
    );
    if (alarmNames.length) await chrome.storage.local.remove(alarmNames);
  } catch {
    // Alarm cleanup is best-effort.
  }
}

async function scheduleSuspiciousBlock(tabId, url, result) {
  if (!tabId || !isHttpUrl(url) || !chrome.alarms?.create) return;
  await clearSuspiciousBlockForTab(tabId);
  const alarmName = suspiciousAlarmName(tabId, url);
  const pending = {
    tabId,
    url: String(url || ""),
    label: String(result?.label || "suspicious").toLowerCase(),
    risk_score: Number(result?.risk_score || 0),
    timestamp: Math.floor(Date.now() / 1000),
    block_at: Date.now() + SUSPICIOUS_GRACE_MS,
  };
  await chrome.storage.local.set({ [alarmName]: pending });
  chrome.alarms.create(alarmName, { when: pending.block_at });
}

async function handleSuspiciousBlockAlarm(alarmName) {
  if (!String(alarmName || "").startsWith(SUSPICIOUS_BLOCK_ALARM_PREFIX)) return;
  const stored = await chrome.storage.local.get([alarmName]);
  const pending = stored?.[alarmName];
  await chrome.storage.local.remove([alarmName]);
  if (!pending?.tabId || !pending?.url) return;

  try {
    const tab = await chrome.tabs.get(pending.tabId);
    if (!tab?.url || tab.url !== pending.url) return;
    const settings = await chrome.storage.local.get([
      "protection_enabled",
      "web_protection",
      "block_suspicious",
      "emergency_lockdown",
    ]);
    if (
      settings.protection_enabled === false ||
      settings.web_protection === false ||
      settings.block_suspicious === false ||
      settings.emergency_lockdown
    ) {
      return;
    }
    await notifyThreat({
      label: "suspicious",
      riskScore: pending.risk_score,
      target: pending.url,
      kind: "Suspicious Website Blocked",
    });
    await forceOpenBlockedPage(pending.tabId, "suspicious", pending.risk_score, pending.url);
  } catch {
    // The tab may have closed or navigated away.
  }
}

function downloadScanKey(downloadItem) {
  return [
    downloadItem?.id ?? "manual",
    String(downloadItem?.finalUrl || downloadItem?.url || ""),
    String(downloadItem?.filename || downloadItem?.byExtensionName || ""),
  ].join("|");
}

async function scanDownloadCandidate(downloadItem, settingsOverride = null) {
  const settings =
    settingsOverride ||
    (await chrome.storage.local.get([
      "protection_enabled",
      "web_protection",
      "download_protection",
      "download_pause_until_safe",
      "malware_protection",
      "phishing_protection",
      "block_threats",
      "block_suspicious",
      "emergency_lockdown",
    ]));

  if (
    settings.protection_enabled === false ||
    settings.download_protection === false ||
    settings.emergency_lockdown
  ) {
    return null;
  }

  const downloadUrl = String(downloadItem?.finalUrl || downloadItem?.url || "");
  const filename = String(
    downloadItem?.filename ||
      downloadItem?.byExtensionName ||
      downloadItem?.suggestedFilename ||
      downloadItem?.fileName ||
      "download"
  );
  const localPath = String(downloadItem?.filename || "");

  const modelResult =
    settings.web_protection !== false && isScannable(downloadUrl)
      ? await apiPostWithTimeout("/scan-url", { url: downloadUrl }, DOWNLOAD_SCAN_TIMEOUT_MS)
      : null;
  const localFileResult =
    localPath
      ? await apiPostWithTimeout(
          "/scan-local-file",
          { path: localPath, name: filename },
          DOWNLOAD_SCAN_TIMEOUT_MS
        )
      : null;
  const heuristicResult = evaluateDownloadByFilename(filename);
  const mergedNetworkAndLocal = mergeAssessmentResults(modelResult, localFileResult);
  const finalResult =
    mergeAssessmentResults(mergedNetworkAndLocal, heuristicResult) || {
      label: "safe",
      confidence: 0.72,
      risk_score: 8,
      warnings: ["No risky download URL or high-risk file extension indicators were found."],
      engine: "Sentinel AI Download Shield",
      timestamp: Math.floor(Date.now() / 1000),
    };

  const sourceTarget = `download:${filename}`;
  await updateAfterScan(sourceTarget, finalResult, { kind: "download" });

  // Record to server-side database for persistent history
  try {
    await apiAuthPost("/scans/record", {
      scan_type: "download",
      target: `download:${filename}`,
      label: finalResult.label || "safe",
      risk_score: Number(finalResult.risk_score || 0),
      confidence: Number(finalResult.confidence || 0),
      engine: finalResult.engine || "Sentinel AI Download Shield",
      warnings: finalResult.warnings || [],
      details: { url: downloadUrl, filename, local_path: localPath || null },
      source: "auto-download",
    });
  } catch (e) {
    // Server offline — local storage already has the record
  }

  if (finalResult.label !== "safe") {
    await notifyThreat({
      label: finalResult.label,
      riskScore: finalResult.risk_score,
      target: filename,
      kind: "Download",
    });
  }

  return finalResult;
}

async function pauseDownloadUntilVerdict(downloadItem) {
  if (!downloadItem?.id || !chrome.downloads?.pause) return false;
  try {
    await chrome.downloads.pause(downloadItem.id);
    return true;
  } catch {
    return false;
  }
}

async function resumeDownloadIfSafe(downloadItem, result, settings) {
  if (!downloadItem?.id || !chrome.downloads?.resume) return;
  if (shouldBlockDownload(result, settings)) return;
  try {
    await chrome.downloads.resume(downloadItem.id);
  } catch {
    // The item may already be complete, interrupted, or no longer resumable.
  }
}

async function cancelDownloadIfThreat(downloadItem, result, settings) {
  if (!downloadItem?.id) return false;
  if (!shouldBlockDownload(result, settings)) return false;
  try {
    let canceled = false;
    if (chrome.downloads?.cancel) {
      await chrome.downloads.cancel(downloadItem.id);
      canceled = true;
    }
    // If already completed, attempt deletion from disk.
    if (!canceled && downloadItem?.state === "complete" && chrome.downloads?.removeFile) {
      await chrome.downloads.removeFile(downloadItem.id);
      canceled = true;
    }
    if (downloadItem?.state === "complete" && chrome.downloads?.erase) {
      await chrome.downloads.erase({ id: downloadItem.id });
    }
    await notifyThreat({
      label: result?.label || "malware",
      riskScore: result?.risk_score || 100,
      target: downloadItem?.filename || downloadItem?.url || "download",
      kind: "Download Blocked",
    });
    return canceled;
  } catch {
    return false;
  }
}

async function handleIncomingDownload(downloadItem) {
  if (downloadItem?.id && processedDownloadIds.has(downloadItem.id)) {
    return;
  }

  const settings = await chrome.storage.local.get([
    "protection_enabled",
    "web_protection",
    "download_protection",
    "download_pause_until_safe",
    "malware_protection",
    "phishing_protection",
    "block_threats",
    "block_suspicious",
    "emergency_lockdown",
  ]);

  if (
    settings.protection_enabled === false ||
    settings.download_protection === false ||
    settings.emergency_lockdown
  ) {
    if (downloadItem?.id) {
      processedDownloadIds.set(downloadItem.id, Date.now());
    }
    return;
  }

  const key = downloadScanKey(downloadItem);
  downloadScanCache.set(key, Date.now());

  if (typeof SentinelDownloadScanner !== "undefined" && !downloadStartNotifCache.has(downloadItem?.id)) {
    try {
      await SentinelDownloadScanner.notifyDownloadStarted(downloadItem);
      if (downloadItem?.id) downloadStartNotifCache.set(downloadItem.id, Date.now());
    } catch (e) {
      console.warn("[Sentinel AI] Download start notification failed:", e?.message || e);
    }
  }

  const paused = settings.download_pause_until_safe !== false
    ? await pauseDownloadUntilVerdict(downloadItem)
    : false;
  const result = await scanDownloadCandidate(downloadItem, settings);
  const canceled = await cancelDownloadIfThreat(downloadItem, result, settings);
  if (paused && !canceled) {
    await resumeDownloadIfSafe(downloadItem, result, settings);
  }

  // ── Premium Overlay Notifications for Downloads ─────────────────────
  if (downloadItem?.id && result) {
    downloadVerdictCache.set(downloadItem.id, {
      result,
      item: {
        id: downloadItem.id,
        filename: downloadItem.filename,
        suggestedFilename: downloadItem.suggestedFilename,
        byExtensionName: downloadItem.byExtensionName,
        finalUrl: downloadItem.finalUrl,
        url: downloadItem.url,
        state: downloadItem.state,
      },
      ts: Date.now(),
    });
  }

  const label = String(result?.label || "").toLowerCase();
  const shouldNotifyNow = canceled || label === "malware" || label === "phishing" || downloadItem?.state === "complete";
  if (typeof SentinelDownloadScanner !== "undefined" && result && shouldNotifyNow) {
    try {
      await SentinelDownloadScanner.notifyDownloadResult(downloadItem, result);
      if (downloadItem?.id) {
        downloadVerdictCache.delete(downloadItem.id);
        downloadStartNotifCache.delete(downloadItem.id);
      }
    } catch (e) {
      console.warn("[Sentinel AI] Download notification failed:", e?.message || e);
    }
  }

  if (downloadItem?.id) {
    processedDownloadIds.set(downloadItem.id, Date.now());
  }
}

function isYoutubeStrictUrl(url) {
  return matchByRegex(url, YOUTUBE_STRICT_MATCH);
}

function isYouTubeHostLike(url) {
  const host = hostOf(url);
  return (
    /(^|\.)youtube\.com$/i.test(host) ||
    /(^|\.)youtube-nocookie\.com$/i.test(host) ||
    /(^|\.)youtubei\.googleapis\.com$/i.test(host) ||
    /(^|\.)googlevideo\.com$/i.test(host)
  );
}

function getBlockCategory(url) {
  if (!url) return null;
  if (isYouTubeHostLike(url) && !isYoutubeStrictUrl(url)) return null;
  if (isYoutubeStrictUrl(url)) return "ad";
  if (matchByRegex(url, AD_MATCH)) return "ad";
  if (matchByRegex(url, TRACKER_MATCH)) return "tracker";
  return null;
}

function getBlockCategoryByRuleId(ruleId) {
  const id = Number(ruleId || 0);
  if (id >= AD_RULE_ID_START && id < TRACKER_RULE_ID_START) return "ad";
  if (id >= TRACKER_RULE_ID_START && id < YOUTUBE_RULE_ID_START) return "tracker";
  if (id >= YOUTUBE_RULE_ID_START && id < THREAT_RULE_ID_START) return "ad";
  if (id >= STATIC_RULE_ID_START && id <= STATIC_RULE_ID_END) return "static";
  return null;
}

function adRuleIds() {
  return [
    ...AD_FILTERS.map((_, idx) => AD_RULE_ID_START + idx),
    ...TRACKER_FILTERS.map((_, idx) => TRACKER_RULE_ID_START + idx),
    ...YOUTUBE_STRICT_FILTERS.map((_, idx) => YOUTUBE_RULE_ID_START + idx),
    ...YOUTUBE_STRICT_REGEX_FILTERS.map((_, idx) => YOUTUBE_RULE_ID_START + YOUTUBE_STRICT_FILTERS.length + idx),
  ];
}

function buildRuleSet(filters, startId, conditionBase) {
  return filters.map((urlFilter, idx) => ({
    id: startId + idx,
    priority: 1,
    action: { type: "block" },
    condition: {
      urlFilter,
      ...conditionBase,
    },
  }));
}

function buildRegexRuleSet(filters, startId, conditionBase) {
  return filters.map((regexFilter, idx) => ({
    id: startId + idx,
    priority: 2,
    action: { type: "block" },
    condition: {
      regexFilter,
      ...conditionBase,
    },
  }));
}

function buildAdRulesFromSettings(settings) {
  if (settings.protection_enabled === false) {
    return [];
  }

  const rules = [];
  const commonCondition = {
    domainType: "thirdParty",
    resourceTypes: ["script", "image", "xmlhttprequest", "sub_frame", "ping", "media"],
  };

  if (settings.ad_block_enabled !== false) {
    rules.push(...buildRuleSet(AD_FILTERS, AD_RULE_ID_START, commonCondition));
  }

  if (settings.tracker_block_enabled !== false) {
    rules.push(...buildRuleSet(TRACKER_FILTERS, TRACKER_RULE_ID_START, commonCondition));
  }

  if (settings.ad_block_enabled !== false && settings.youtube_strict_blocking !== false) {
    const youtubeInitiators = [
      "youtube.com",
      "www.youtube.com",
      "m.youtube.com",
      "music.youtube.com",
      "youtube-nocookie.com",
      "www.youtube-nocookie.com",
    ];
    const youtubeRequestDomains = [
      "youtube.com",
      "www.youtube.com",
      "youtubei.googleapis.com",
      "googlevideo.com",
      "www.googlevideo.com",
      "doubleclick.net",
      "googleads.g.doubleclick.net",
      "ytimg.com",
      "s.ytimg.com",
    ];
    rules.push(
      ...buildRuleSet(YOUTUBE_STRICT_FILTERS, YOUTUBE_RULE_ID_START, {
        resourceTypes: ["script", "xmlhttprequest", "sub_frame", "ping", "media", "other"],
        initiatorDomains: youtubeInitiators,
        requestDomains: youtubeRequestDomains,
      })
    );
    rules.push(
      ...buildRegexRuleSet(
        YOUTUBE_STRICT_REGEX_FILTERS,
        YOUTUBE_RULE_ID_START + YOUTUBE_STRICT_FILTERS.length,
        {
          resourceTypes: ["media", "xmlhttprequest", "other"],
          initiatorDomains: youtubeInitiators,
          requestDomains: youtubeRequestDomains,
        }
      )
    );
  }

  return rules;
}

async function withState(mutator) {
  const current = await chrome.storage.local.get(STATE_KEYS);
  const state = { ...defaultState(), ...current };
  mutator(state);
  await chrome.storage.local.set(state);
  return state;
}

async function applyEmergencyLockdown(enabled) {
  const addRules = enabled
    ? [
        {
          id: EMERGENCY_RULE_ID,
          priority: 1000,
          action: { type: "block" },
          condition: { urlFilter: "|http", resourceTypes: ["main_frame", "sub_frame"] },
        },
      ]
    : [];

  try {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [EMERGENCY_RULE_ID],
      addRules,
    });
  } catch (error) {
    console.warn("[Sentinel AI] Unable to update lockdown rule:", error?.message || error);
  }
}

async function applyAdBlockRules(settings = {}) {
  const addRules = buildAdRulesFromSettings(settings);
  try {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: adRuleIds(),
      addRules,
    });
  } catch (error) {
    console.warn("[Sentinel AI] Unable to update ad/tracker rules:", error?.message || error);
    const fallbackRules = addRules.filter((rule) => !rule?.condition?.regexFilter);
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: adRuleIds(),
        addRules: fallbackRules,
      });
      console.warn("[Sentinel AI] Applied fallback ad/tracker rules without regex filters.");
    } catch (fallbackError) {
      console.warn(
        "[Sentinel AI] Fallback ad/tracker rule update failed:",
        fallbackError?.message || fallbackError
      );
    }
  }
}

// Internal helper — adds a hard DNR session rule for a hostname.
// Called both by the auto-detection path and by the user-initiated
// "Return to Secure Environment" block action.
async function applyHardBlock(hostname) {
  if (!hostname || sessionThreatRules.has(hostname)) return;

  const ruleId = nextThreatRuleId++;
  if (nextThreatRuleId >= THREAT_RULE_ID_START + MAX_SESSION_THREAT_RULES) {
    nextThreatRuleId = THREAT_RULE_ID_START;
  }

  const removeRuleIds = [];
  if (sessionThreatRules.size >= MAX_SESSION_THREAT_RULES) {
    const oldest = sessionThreatRules.entries().next().value;
    if (oldest) {
      removeRuleIds.push(oldest[1]);
      sessionThreatRules.delete(oldest[0]);
    }
  }
  if ([...sessionThreatRules.values()].includes(ruleId)) {
    removeRuleIds.push(ruleId);
    for (const [host, id] of sessionThreatRules.entries()) {
      if (id === ruleId) sessionThreatRules.delete(host);
    }
  }

  try {
    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds,
      addRules: [
        {
          id: ruleId,
          priority: 900,
          action: { type: "block" },
          condition: {
            urlFilter: `||${hostname}^`,
            resourceTypes: ["main_frame", "sub_frame", "script", "xmlhttprequest"],
          },
        },
      ],
    });
    sessionThreatRules.set(hostname, ruleId);
    console.log(`[Sentinel AI] Hard-blocked: ${hostname} (rule ${ruleId})`);
  } catch (error) {
    console.warn("[Sentinel AI] Unable to add session threat rule:", error?.message || error);
  }
}

async function rememberSessionThreat(url, result) {
  if (!isHttpUrl(url) || !isThreat(result?.label)) return;
  let hostname = "";
  try { hostname = new URL(url).hostname.toLowerCase(); } catch { return; }
  await applyHardBlock(hostname);
}

async function ensureRuntimeRulesFromSettings() {
  const settings = await chrome.storage.local.get([
    "protection_enabled",
    "emergency_lockdown",
    "ad_block_enabled",
    "tracker_block_enabled",
    "youtube_strict_blocking",
    "sentinel_user_blocked_domains",
  ]);
  await applyEmergencyLockdown(!!settings.emergency_lockdown);
  await applyAdBlockRules(settings);

  // Re-apply hard blocks the user chose via "Return to Secure Environment".
  // Session rules are cleared on browser restart so we re-apply from storage.
  const userBlocked = Array.isArray(settings.sentinel_user_blocked_domains)
    ? settings.sentinel_user_blocked_domains
    : [];
  for (const hostname of userBlocked) {
    await applyHardBlock(hostname);
  }
  if (userBlocked.length) {
    console.log(`[Sentinel AI] Re-applied ${userBlocked.length} user-blocked domain(s).`);
  }
}

async function apiPost(path, body) {
  return apiPostWithTimeout(path, body, TIMEOUT_MS);
}

async function apiPostWithTimeout(path, body, timeoutMs = TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`${API_BASE}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    return response.ok ? await response.json() : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * POST to backend WITH the user's auth token.
 * This ensures scan records are associated with the logged-in user's ID in the database.
 * Without auth, scans are saved as anonymous (user_id=null) and can't be restored on re-login.
 */
async function apiAuthPost(path, body, timeoutMs = TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const { auth_token } = await chrome.storage.local.get(["auth_token"]);
    const headers = { "Content-Type": "application/json" };
    if (auth_token) headers["Authorization"] = `Bearer ${auth_token}`;
    const response = await fetch(`${API_BASE}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    return response.ok ? await response.json() : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.local.get(STATE_KEYS);
  const merged = { ...defaultState(), ...current };
  await chrome.storage.local.set(merged);
  await ensureRuntimeRulesFromSettings();

  // Initialize weekly scan scheduler
  if (typeof SentinelWeeklyScheduler !== 'undefined') {
    await SentinelWeeklyScheduler.init();
  }
  console.log("[Sentinel AI] Installed and initialized with notification system.");
});

chrome.runtime.onStartup.addListener(async () => {
  await withState(() => {});
  await ensureRuntimeRulesFromSettings();

  // Re-init weekly scheduler on browser restart
  if (typeof SentinelWeeklyScheduler !== 'undefined') {
    await SentinelWeeklyScheduler.init();
  }
});

ensureRuntimeRulesFromSettings();

async function updateAfterScan(url, result, opts = {}) {
  const nowMs = Date.now();
  const today = dayKey(nowMs);
  const label = String(result?.label || "").toLowerCase();
  const riskScore = Number(result?.risk_score || 0);
  const timestamp = Number(result?.timestamp || Math.floor(nowMs / 1000));
  const kind = String(opts.kind || "url").toLowerCase();

  await withState((state) => {
    state.total_scans += 1;
    state.last_scan = nowMs;

    state.scan_history.unshift({
      url: String(url || "").slice(0, 160),
      label,
      risk: riskScore,
      timestamp,
    });
    if (state.scan_history.length > 300) state.scan_history.length = 300;

    const daily = ensureDaily(state.activity_daily, today);
    daily.scans += 1;

    if (label === "safe") {
      state.safe_traffic_count += 1;
      daily.safe += 1;
    } else if (label === "suspicious") {
      if (kind === "url") state.suspicious_urls += 1;
      state.suspicious_events += 1;
      daily.suspicious += 1;
      daily.threat += 1;
    } else if (label === "phishing") {
      if (kind === "url") state.threats_blocked += 1;
      state.malware_detected += 1;
      state.phishing_attempts += 1;
      daily.phishing += 1;
      daily.threat += 1;
    } else if (label === "malware") {
      if (kind === "url") state.threats_blocked += 1;
      state.malware_detected += 1;
      daily.malware += 1;
      daily.threat += 1;
    } else {
      state.suspicious_events += 1;
      daily.threat += 1;
    }

    trimDaily(state.activity_daily, 30);
  });

  // ── Server-side recording (fire-and-forget) ─────────────────────────────
  if (kind === "url") {
    apiAuthPost("/scans/record", {
      scan_type: "url",
      target: String(url || "").slice(0, 2000),
      label, risk_score: riskScore,
      confidence: Number(result?.confidence || 0),
      engine: result?.engine || "Sentinel AI",
      warnings: result?.warnings || [],
      source: "real-time",
    }).catch(() => {});
  }
}

function estimateSavedMb(kind, resourceType) {
  const byType = {
    media: 1.8,
    image: 0.24,
    script: 0.09,
    sub_frame: 0.16,
    xmlhttprequest: 0.07,
    ping: 0.01,
  };
  let value = byType[resourceType] || 0.05;
  if (kind === "tracker") value *= 0.6;
  return Number(value.toFixed(3));
}

function hostOf(url) {
  try {
    return new URL(url).hostname || "unknown";
  } catch {
    return "unknown";
  }
}

async function incrementAdTrackerCounter(url, kind = "ad", meta = {}) {
  const key = `${kind}:${String(url || "").slice(0, 220)}:${String(meta.source || "network")}`;
  const now = Date.now();
  const previous = adRequestCache.get(key) || 0;
  if (now - previous < AD_REQUEST_TTL) return;
  adRequestCache.set(key, now);

  const savedMb = estimateSavedMb(kind, meta.resourceType || "other");
  const host = hostOf(url);

  await withState((state) => {
    if (kind === "tracker") state.trackers_blocked_total += 1;
    else state.ads_blocked_total += 1;

    state.ads_trackers_blocked = state.ads_blocked_total + state.trackers_blocked_total;
    state.ad_data_saved_mb = Number((Number(state.ad_data_saved_mb || 0) + savedMb).toFixed(3));

    state.ad_block_log.unshift({
      timestamp: Math.floor(now / 1000),
      kind,
      domain: host,
      url: String(url || "").slice(0, 220),
      resourceType: String(meta.resourceType || "other"),
      source: String(meta.source || "network"),
      savedMb,
    });
    if (state.ad_block_log.length > 300) state.ad_block_log.length = 300;

    const daily = ensureDaily(state.activity_daily, dayKey(now));
    if (kind === "tracker") daily.trackers += 1;
    else daily.ads += 1;
    daily.data_saved_mb = Number((Number(daily.data_saved_mb || 0) + savedMb).toFixed(3));
    trimDaily(state.activity_daily, 30);
  });
}

function buildBlockedUrl(label, riskScore, url) {
  return (
    chrome.runtime.getURL("blocked.html") +
    `?label=${encodeURIComponent(String(label || "threat"))}` +
    `&risk=${encodeURIComponent(Number(riskScore || 0))}` +
    `&url=${encodeURIComponent(String(url || ""))}`
  );
}

async function forceOpenBlockedPage(tabId, label, riskScore, url) {
  if (!tabId) return;
  const blockedUrl = buildBlockedUrl(label, riskScore, url);
  try {
    await chrome.tabs.update(tabId, { url: blockedUrl });
  } catch {
    try {
      await chrome.tabs.create({ url: blockedUrl, active: true });
    } catch (error) {
      console.warn("[Sentinel AI] Failed to open blocked page:", error?.message || error);
    }
  }
}

async function scanUrl(url, tabId, opts = {}) {
  // STRICT PROTOCOL GATE: Never scan local files, data URIs, or browser-internal pages
  if (!isHttpUrl(url)) {
    return {
      label: "safe",
      confidence: 1.0,
      risk_score: 0,
      warnings: [],
      engine: "Sentinel AI Protocol Filter",
      timestamp: Math.floor(Date.now() / 1000),
    };
  }

  const running = inFlightUrlScans.get(url);
  if (running) return running;

  const cached = opts.deepScan === true ? null : urlCache.get(url);
  if (cached && Date.now() - cached.ts < CACHE_TTL) return cached.result;

  const host = hostOfUrl(url);
  const hostCached = opts.deepScan === true ? null : host ? hostCache.get(host) : null;
  if (hostCached && Date.now() - hostCached.ts < HOST_CACHE_TTL) {
    return hostCached.result;
  }

  const scanPromise = (async () => {
  const policySettings = await chrome.storage.local.get([
    "domain_policy_allowlist",
    "domain_policy_blocklist",
  ]);
  const policy = findDomainPolicy(url, policySettings);
  if (policy.action === "allow") {
    const result = {
      label: "safe",
      confidence: 0.99,
      risk_score: 0,
      warnings: [`Allowed by custom domain policy (${policy.pattern}).`],
      engine: "Sentinel AI Domain Policy",
      timestamp: Math.floor(Date.now() / 1000),
    };
    urlCache.set(url, { result, ts: Date.now() });
    await updateAfterScan(url, result, { kind: "url" });
    if (tabId) chrome.action.setBadgeText({ text: "", tabId });
    if (host) hostCache.set(host, { result, ts: Date.now() });
    return result;
  }
  if (policy.action === "block") {
    const result = {
      label: "malware",
      confidence: 1,
      risk_score: 100,
      warnings: [`Detected by custom domain policy (${policy.pattern}).`],
      engine: "Sentinel AI Domain Policy",
      timestamp: Math.floor(Date.now() / 1000),
    };
    urlCache.set(url, { result, ts: Date.now() });
    await updateAfterScan(url, result, { kind: "url" });
    if (tabId) {
      chrome.action.setBadgeText({ text: "!", tabId });
      chrome.action.setBadgeBackgroundColor({ color: "#FF4444", tabId });
    }
    if (host) hostCache.set(host, { result, ts: Date.now() });
    return result;
  }

  // Only HTTP/HTTPS URLs reach the backend AI engine
  const result = await apiPost("/scan-url", { url, deep_scan: opts.deepScan === true });
  if (!result) return null;
  urlCache.set(url, { result, ts: Date.now() });
  if (host) hostCache.set(host, { result, ts: Date.now() });

  await updateAfterScan(url, result, { kind: "url" });

  const blockSettings = await chrome.storage.local.get([
    "protection_enabled",
    "web_protection",
    "malware_protection",
    "phishing_protection",
    "block_threats",
    "block_suspicious",
    "emergency_lockdown",
  ]);
  if (
    opts.allowBlock !== false &&
    tabId &&
    blockSettings.protection_enabled !== false &&
    blockSettings.web_protection !== false &&
    !blockSettings.emergency_lockdown &&
    shouldBlockUrlResult(result, blockSettings)
  ) {
    // NOTE: We do NOT call rememberSessionThreat() here.
    // Hard DNR session rules would silently block the hostname at network level,
    // preventing the blocked page "Continue" button from ever working and causing
    // repeated silent blocks on future visits (bypassing the warning page).
    // Instead we rely solely on the redirect-to-blocked-page approach: every
    // visit to a threat URL will trigger a fresh scan and show the blocked page.
    await clearSuspiciousBlockForTab(tabId);
    await forceOpenBlockedPage(tabId, result.label, result.risk_score, url);
  }

  if (isThreat(result.label)) {
    if (tabId) {
      chrome.action.setBadgeText({ text: "!", tabId });
      chrome.action.setBadgeBackgroundColor({ color: "#FF4444", tabId });
    }
    await notifyThreat({
      label: result.label,
      riskScore: result.risk_score,
      target: url,
      kind: "URL",
    });

    // ── Show premium phishing overlay notification ──────────────────
    if (typeof SentinelNotificationEngine !== 'undefined' && tabId) {
      try {
        const phishNotif = SentinelNotificationEngine.createPhishingAlert(
          url, result.risk_score, tabId
        );
        await SentinelNotificationEngine.dispatch(tabId, phishNotif);
      } catch (e) {
        console.warn('[Sentinel AI] Phishing overlay failed:', e?.message || e);
      }
    }
  } else if (result.label === "suspicious") {
    if (tabId) {
      chrome.action.setBadgeText({ text: "?", tabId });
      chrome.action.setBadgeBackgroundColor({ color: "#FFA500", tabId });
    }
    if (
      tabId &&
      blockSettings.protection_enabled !== false &&
      blockSettings.web_protection !== false &&
      blockSettings.block_suspicious !== false &&
      !blockSettings.emergency_lockdown
    ) {
      await notifySuspiciousGrace({ url, riskScore: result.risk_score, tabId });
      await scheduleSuspiciousBlock(tabId, url, result);
    }
  } else if (tabId) {
    await clearSuspiciousBlockForTab(tabId);
    chrome.action.setBadgeText({ text: "", tabId });
  }

  return result;
  })();

  inFlightUrlScans.set(url, scanPromise);
  try {
    return await scanPromise;
  } finally {
    inFlightUrlScans.delete(url);
  }
}

async function protectionAllowsNavigationScan() {
  const {
    profile_logged_in,
    auth_token,
    protection_enabled,
    real_time_scan,
    live_monitoring,
    web_protection,
    emergency_lockdown,
  } = await chrome.storage.local.get([
    "profile_logged_in",
    "auth_token",
    "protection_enabled",
    "real_time_scan",
    "live_monitoring",
    "web_protection",
    "emergency_lockdown",
  ]);
  return (
    profile_logged_in === true &&
    !!auth_token &&
    protection_enabled !== false &&
    real_time_scan !== false &&
    live_monitoring !== false &&
    web_protection !== false &&
    !emergency_lockdown
  );
}

async function scanNavigation(tabId, url, reason = "navigation") {
  // Double-check: only scan HTTP/HTTPS web URLs, never local files or browser pages
  if (!tabId || !isHttpUrl(url) || !isScannable(url)) return;

  // ── Single-use bypass check ──────────────────────────────────────────────
  // When the user clicks "Continue with this site" on the blocked page, the
  // BYPASS_SITE handler stores a one-time token here.  We consume it on the
  // first navigation event that fires for this tab+hostname (onBeforeNavigate
  // or onUpdated url-change), then stamp navigationScanCache so that all
  // subsequent events for the same URL (status=loading, status=complete etc.)
  // are deduped for 2.5 s and never trigger a second scan.
  // The NEXT visit (after the 2.5 s window has expired) will be scanned fresh
  // and the blocked page will be shown again — the user must choose every time.
  let bypassHostname = "";
  try { bypassHostname = new URL(url).hostname.toLowerCase(); } catch { /* ignore */ }
  const bypassKey = `${tabId}:${bypassHostname}`;
  if (bypassSet.has(bypassKey)) {
    bypassSet.delete(bypassKey); // consumed — single use only
    // ── CRITICAL: stamp navCache so loading/complete events are deduped ───
    navigationScanCache.set(`${tabId}:${url}`, Date.now());
    console.log(`[Sentinel AI] One-time bypass used for ${bypassHostname} on tab ${tabId}`);
    return; // allow this navigation without scanning
  }

  if (!(await protectionAllowsNavigationScan())) return;

  const key = `${tabId}:${url}`;
  const previous = navigationScanCache.get(key) || 0;
  if (Date.now() - previous < 2500) return;
  navigationScanCache.set(key, Date.now());

  tabBehavior.set(tabId, freshCounters());
  try {
    await scanUrl(url, tabId);
  } catch (error) {
    console.warn(`[Sentinel AI] ${reason} scan failed:`, error?.message || error);
  }
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const url = changeInfo.url || tab?.url;
  if (!isScannable(url)) return;
  if (changeInfo.url || changeInfo.status === "loading" || changeInfo.status === "complete") {
    await scanNavigation(tabId, url, changeInfo.url ? "url-change" : changeInfo.status);
  }
});

if (chrome.webNavigation?.onBeforeNavigate) {
  chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    if (details.frameId !== 0) return;
    await scanNavigation(details.tabId, details.url, "before-navigate");
  });
}

chrome.tabs.onRemoved.addListener((tabId) => {
  tabBehavior.delete(tabId);
  for (const key of navigationScanCache.keys()) {
    if (key.startsWith(`${tabId}:`)) navigationScanCache.delete(key);
  }
  // Clean up any unused bypass tokens for this tab
  for (const key of bypassSet) {
    if (key.startsWith(`${tabId}:`)) bypassSet.delete(key);
  }
  clearSuspiciousBlockForTab(tabId);
});

if (chrome.alarms?.onAlarm) {
  chrome.alarms.onAlarm.addListener(async (alarm) => {
    // Handle weekly scan alarm
    if (typeof SentinelWeeklyScheduler !== 'undefined') {
      try {
        const handled = await SentinelWeeklyScheduler.handleAlarm(alarm?.name);
        if (handled) return;
      } catch (e) {
        console.warn('[Sentinel AI] Weekly alarm failed:', e?.message || e);
      }
    }

    // Handle suspicious site block alarm
    handleSuspiciousBlockAlarm(alarm?.name).catch((error) => {
      console.warn("[Sentinel AI] Suspicious-site timed block failed:", error?.message || error);
    });
  });
}

if (chrome.history?.onVisited) {
  chrome.history.onVisited.addListener(async (historyItem) => {
    const url = historyItem?.url;
    if (!isScannable(url)) return;

    const settings = await chrome.storage.local.get([
      "profile_logged_in",
      "auth_token",
      "protection_enabled",
      "real_time_scan",
      "live_monitoring",
      "web_protection",
      "emergency_lockdown",
    ]);
    if (settings.profile_logged_in !== true || !settings.auth_token) {
      return;
    }
    if (
      settings.protection_enabled === false ||
      settings.real_time_scan === false ||
      settings.live_monitoring === false ||
      settings.web_protection === false ||
      settings.emergency_lockdown
    ) {
      return;
    }

    await scanUrl(url, null);
  });
}

if (chrome.downloads?.onCreated) {
  chrome.downloads.onCreated.addListener(async (downloadItem) => {
    try {
      const startedMs = Date.parse(String(downloadItem?.startTime || ""));
      if (Number.isFinite(startedMs) && Date.now() - startedMs > 2 * 60 * 1000) return;

      await handleIncomingDownload(downloadItem);
    } catch (error) {
      console.warn("[Sentinel AI] Download scan failed:", error?.message || error);
    }
  });
}

if (chrome.downloads?.onChanged) {
  chrome.downloads.onChanged.addListener(async (delta) => {
    try {
      if (!delta?.id) return;
      if (processedDownloadIds.has(delta.id)) return;
      if (!delta.filename && delta.state?.current !== "complete") return;

      if (delta.state?.current === "complete") {
        const cached = downloadVerdictCache.get(delta.id);
        if (cached && typeof SentinelDownloadScanner !== "undefined") {
          try {
            const latestItems = await chrome.downloads.search({ id: delta.id });
            const latest = Array.isArray(latestItems) ? latestItems[0] : null;
            await SentinelDownloadScanner.notifyDownloadResult(latest || cached.item, cached.result);
          } catch (e) {
            console.warn("[Sentinel AI] Completion notification failed:", e?.message || e);
          } finally {
            downloadVerdictCache.delete(delta.id);
            downloadStartNotifCache.delete(delta.id);
          }
          return;
        }
      }

      const items = await chrome.downloads.search({ id: delta.id });
      const item = Array.isArray(items) ? items[0] : null;
      if (!item) return;

      const key = downloadScanKey(item);
      const previous = downloadScanCache.get(key) || 0;
      if (Date.now() - previous < CACHE_TTL) return;
      downloadScanCache.set(key, Date.now());
      await handleIncomingDownload(item);
    } catch (error) {
      console.warn("[Sentinel AI] Download rescan failed:", error?.message || error);
    }
  });
}

chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    const url = details?.url;
    if (!url || !isScannable(url)) return;
    if (!String(details.error || "").includes("ERR_BLOCKED_BY_CLIENT")) return;
    const category = getBlockCategory(url);
    if (!category) return;

    chrome.storage.local.get(
      ["protection_enabled", "ad_block_enabled", "tracker_block_enabled", "youtube_strict_blocking"],
      (settings) => {
        if (!settings?.protection_enabled) return;
        if (category === "ad" && settings.ad_block_enabled === false) return;
        if (category === "tracker" && settings.tracker_block_enabled === false) return;
        if (isYoutubeStrictUrl(url) && settings.youtube_strict_blocking === false) return;

        incrementAdTrackerCounter(url, category, {
          resourceType: details.type,
          source: "network-blocked",
        });
      }
    );
  },
  { urls: ["<all_urls>"] }
);

if (chrome.declarativeNetRequest?.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    const request = info?.request || {};
    const url = String(request.url || "");
    if (!url) return;
    const byRule = getBlockCategoryByRuleId(info?.rule?.ruleId);
    const category = byRule === "static" ? getBlockCategory(url) : byRule;
    if (!category) return;
    incrementAdTrackerCounter(url, category, {
      resourceType: request.resourceType || "other",
      source: "dnr-rule-matched",
    });
  });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "AUTH_GOOGLE_START") {
    (async () => {
      try {
        const CLIENT_ID = msg.clientId || OAUTH_GOOGLE_CLIENT_ID;
        const REDIRECT_URI = chrome.identity.getRedirectURL();

        // Log the redirect URI — this MUST be added to Google Cloud Console
        console.log("[Sentinel] Extension ID:", chrome.runtime.id);
        console.log("[Sentinel] Redirect URI (must be in Google Cloud Console):", REDIRECT_URI);

        const authUrl =
          "https://accounts.google.com/o/oauth2/v2/auth" +
          `?client_id=${encodeURIComponent(CLIENT_ID)}` +
          `&response_type=token` +
          `&redirect_uri=${encodeURIComponent(REDIRECT_URI)}` +
          `&scope=${encodeURIComponent("openid email profile")}` +
          `&prompt=select_account`;

        // Launch Google sign-in popup — works on BOTH Edge and Chrome
        let responseUrl;
        try {
          responseUrl = await new Promise((resolve, reject) => {
            chrome.identity.launchWebAuthFlow(
              { url: authUrl, interactive: true },
              (callbackUrl) => {
                if (chrome.runtime.lastError) {
                  reject(new Error(chrome.runtime.lastError.message));
                  return;
                }
                resolve(callbackUrl || "");
              }
            );
          });
        } catch (flowErr) {
          const errMsg = String(flowErr?.message || "");
          if (errMsg.includes("canceled") || errMsg.includes("cancelled") || errMsg.includes("closed") || errMsg.includes("user denied")) {
            sendResponse({ ok: false, error: "Google sign-in was cancelled." });
          } else if (errMsg.includes("redirect") || errMsg.includes("invalid")) {
            sendResponse({
              ok: false,
              error: "Google OAuth redirect error. Add this URI in Google Cloud Console → Credentials → OAuth client → Authorized redirect URIs: " + REDIRECT_URI,
            });
          } else {
            sendResponse({ ok: false, error: "Google sign-in failed: " + errMsg });
          }
          return;
        }

        if (!responseUrl) {
          sendResponse({ ok: false, error: "Google sign-in returned empty response. Please try again." });
          return;
        }

        // Extract access_token from the URL fragment (#access_token=xxx&...)
        const hashFragment = responseUrl.split("#")[1] || "";
        const params = new URLSearchParams(hashFragment);
        const accessToken = params.get("access_token");

        if (!accessToken) {
          const oauthError = params.get("error") || "";
          if (oauthError === "redirect_uri_mismatch") {
            sendResponse({
              ok: false,
              error: "Redirect URI not registered. Add this URI in Google Cloud Console → Credentials → OAuth client → Authorized redirect URIs: " + REDIRECT_URI,
            });
          } else if (oauthError) {
            sendResponse({ ok: false, error: "Google error: " + oauthError });
          } else {
            sendResponse({ ok: false, error: "No access token in Google response." });
          }
          return;
        }

        // Fetch Google user profile with the access token
        const userInfoResp = await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
          headers: { "Authorization": `Bearer ${accessToken}` },
        });

        if (!userInfoResp.ok) {
          sendResponse({ ok: false, error: "Failed to get Google profile (HTTP " + userInfoResp.status + ")." });
          return;
        }

        const userInfo = await userInfoResp.json();

        if (!userInfo.email) {
          sendResponse({ ok: false, error: "Google account email not available." });
          return;
        }

        // Success — return user info to the auth page
        sendResponse({
          ok: true,
          accessToken,
          userInfo: {
            email: userInfo.email,
            name: userInfo.name || "Google User",
            picture: userInfo.picture || "",
            email_verified: userInfo.email_verified !== false,
          },
        });
      } catch (error) {
        sendResponse({ ok: false, error: error?.message || "Google sign-in failed." });
      }
    })();
    return true;
  }

  if (msg.type === "SCAN_URL") {
    chrome.storage.local.get(["profile_logged_in", "auth_token", "protection_enabled", "web_protection"], (settings) => {
      if (settings.profile_logged_in !== true || !settings.auth_token) {
        sendResponse({
          ok: false,
          error: "Please sign in to enable protection.",
          disabled: true,
        });
        return;
      }
      if (settings.protection_enabled === false || settings.web_protection === false) {
        sendResponse({
          ok: false,
          error: "URL scanning is disabled in Settings.",
          disabled: true,
        });
        return;
      }
      scanUrl(msg.url, sender.tab?.id || null, {
        deepScan: msg.deep_scan === true,
        allowBlock: msg.allowBlock === true,
      })
        .then((result) => sendResponse({ ok: true, result }))
        .catch((error) => sendResponse({ ok: false, error: error.message }));
    });
    return true;
  }

  if (msg.type === "SCAN_DOWNLOAD_CANDIDATE") {
    scanDownloadCandidate(msg.download || {})
      .then((result) => sendResponse({ ok: !!result, result }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (msg.type === "BEHAVIOR_EVENT") {
    const tabId = sender.tab?.id;
    if (!tabId) return;
    chrome.storage.local.get(["live_monitoring", "script_blocking", "threat_alerts_enabled"], (cfg) => {
      if (cfg?.live_monitoring === false) return;
      if (cfg?.script_blocking === false && msg.field === "external_script_loads") return;

      const counters = tabBehavior.get(tabId) || freshCounters();
      if (msg.field in counters) counters[msg.field] = (counters[msg.field] || 0) + (msg.delta || 1);
      tabBehavior.set(tabId, counters);

      const elapsed = Date.now() - counters.window_start;
      if (elapsed >= 60000 || counters.crypto_api_calls >= 5 || counters.clipboard_accesses >= 3) {
        const payload = { ...counters };
        delete payload.window_start;
        payload.tab_opens_per_min = +(counters.tab_opens_per_min / Math.max(elapsed / 60000, 1)).toFixed(2);
        payload.redirects_per_min = +(counters.redirects_per_min / Math.max(elapsed / 60000, 1)).toFixed(2);
        payload.form_submits_per_min = +(counters.form_submits_per_min / Math.max(elapsed / 60000, 1)).toFixed(2);
        apiPost("/behavior-analysis", payload).then(async (result) => {
          if (result?.label === "suspicious") {
            if (cfg?.threat_alerts_enabled === false) return;

            // Use premium overlay notification for threat detection
            if (typeof SentinelNotificationEngine !== 'undefined') {
              const threatNotif = SentinelNotificationEngine.createThreatDetected(
                `Suspicious activity detected (risk ${result.risk_score}/100). Script behavior anomaly identified.`,
                tabId
              );
              SentinelNotificationEngine.dispatch(tabId, threatNotif).catch(() => {});
            } else {
              chrome.notifications.create({
                type: "basic",
                iconUrl: "icons/icon48.png",
                title: "Sentinel AI - Suspicious Behaviour",
                message: `Unusual activity on this page (risk ${result.risk_score}/100).`,
              });
            }

            await withState((state) => {
              const daily = ensureDaily(state.activity_daily, dayKey());
              daily.threat += 1;
              trimDaily(state.activity_daily, 30);
            });
          }
        });
        tabBehavior.set(tabId, freshCounters());
      }
    });
    return;
  }

  if (msg.type === "AD_BLOCK_EVENT") {
    const payload = msg?.payload || {};
    const url = payload.url || sender?.tab?.url || "";
    const kind = payload.kind === "tracker" ? "tracker" : "ad";
    const source = String(payload.source || "content");

    // Network-first counting: only count real request blocks and popup prevention.
    // DOM cleanup/hiding is best-effort UX and must not inflate blocked counters.
    const countableContentSources = new Set(["popup-window-open", "popup-anchor"]);
    if (!countableContentSources.has(source)) {
      sendResponse({ ok: true, ignored: true });
      return false;
    }

    // Prevent false inflation on YouTube: DOM cleanup/main-world prune signals are
    // useful for playback control, but they are not guaranteed network blocks.
    if (
      isYouTubeHostLike(url) &&
      (source.startsWith("youtube-main:") ||
        source === "youtube-dom-filter" ||
        source === "generic-dom-filter")
    ) {
      sendResponse({ ok: true, ignored: true });
      return false;
    }

    incrementAdTrackerCounter(url, kind, {
      resourceType: payload.resourceType || "script",
      source,
    })
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (msg.type === "GET_TAB_RESULT") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const url = tabs[0]?.url;
      if (!url || !isScannable(url)) {
        sendResponse({ ok: false });
        return;
      }
      const cached = urlCache.get(url);
      sendResponse({ ok: !!cached, result: cached?.result, url });
    });
    return true;
  }

  if (msg.type === "GET_STATS") {
    chrome.storage.local.get(
      [
        "threats_blocked",
        "malware_detected",
        "suspicious_urls",
        "suspicious_events",
        "phishing_attempts",
        "ads_blocked_total",
        "trackers_blocked_total",
        "ads_trackers_blocked",
        "ad_data_saved_mb",
        "ad_block_log",
        "safe_traffic_count",
        "total_scans",
        "scan_history",
        "activity_daily",
        "last_scan",
      ],
      (data) => sendResponse({ ok: true, data })
    );
    return true;
  }

  if (msg.type === "RECORD_SCAN_RESULT") {
    const payload = msg?.payload || {};
    const result = {
      label: payload.label || "suspicious",
      risk_score: Number(payload.risk_score || 0),
      timestamp: Number(payload.timestamp || Math.floor(Date.now() / 1000)),
    };
    const source = payload.url || payload.source || "manual-scan";
    const kind = payload.kind || "manual";
    updateAfterScan(source, result, { kind })
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (msg.type === "GET_SETTINGS") {
    chrome.storage.local.get(
      [
        "protection_enabled",
        "real_time_scan",
        "live_monitoring",
        "malware_protection",
        "phishing_protection",
        "script_blocking",
        "web_protection",
        "download_protection",
        "download_pause_until_safe",
        "block_threats",
        "block_suspicious",
        "emergency_lockdown",
        "ad_block_enabled",
        "tracker_block_enabled",
        "popup_block_enabled",
        "youtube_strict_blocking",
        "domain_policy_allowlist",
        "domain_policy_blocklist",
        "threat_alerts_enabled",
        "notif_download_scanning_enabled",
        "notif_phishing_alert_enabled",
        "notif_malicious_blocked_enabled",
        "notif_scan_complete_enabled",
        "notif_safe_download_enabled",
        "notif_threat_detected_enabled",
        "notif_weekly_scan_enabled",
        "weekly_reports_enabled",
      ],
      (data) => sendResponse({ ok: true, settings: data })
    );
    return true;
  }

  if (msg.type === "UPDATE_SETTINGS") {
    const updates = msg?.updates || {};
    chrome.storage.local.set(updates, async () => {
      if (
        Object.prototype.hasOwnProperty.call(updates, "protection_enabled") ||
        Object.prototype.hasOwnProperty.call(updates, "ad_block_enabled") ||
        Object.prototype.hasOwnProperty.call(updates, "tracker_block_enabled") ||
        Object.prototype.hasOwnProperty.call(updates, "youtube_strict_blocking")
      ) {
        const settings = await chrome.storage.local.get([
          "protection_enabled",
          "ad_block_enabled",
          "tracker_block_enabled",
          "youtube_strict_blocking",
        ]);
        await applyAdBlockRules(settings);
      }
      sendResponse({ ok: true });
    });
    return true;
  }

  /* ── Notification System Action Handler ─────────────────────────────── */
  if (msg.type === "SENTINEL_NOTIFICATION_ACTION") {
    (async () => {
      const { action, kind, url, tabId: notifTabId, filename, riskScore } = msg;
      try {
        switch (kind) {
          case "phishing":
            if (action === "block" || action === "auto-block") {
              // Force block: redirect to blocked page
              if (notifTabId) {
                await rememberSessionThreat(url, { label: "phishing" });
                await forceOpenBlockedPage(notifTabId, "phishing", riskScore || 95, url);
              }
            } else if (action === "continue") {
              // If risk > 85, force block anyway
              if (Number(riskScore || 0) > 85 && notifTabId) {
                await forceOpenBlockedPage(notifTabId, "phishing", riskScore, url);
              }
              // else: allow — user accepted the risk
            }
            break;

          case "weekly_scan":
            if (action === "scan-now" && typeof SentinelWeeklyScheduler !== 'undefined') {
              SentinelWeeklyScheduler.runWeeklyScan().catch(() => {});
            } else if (action === "later" && typeof SentinelWeeklyScheduler !== 'undefined') {
              SentinelWeeklyScheduler.delayWeeklyScan().catch(() => {});
            }
            break;

          case "safe_download":
            if (action === "open-file") {
              if (typeof SentinelDownloadScanner !== 'undefined') {
                SentinelDownloadScanner.openSafeFile(msg.downloadId).catch(() => {});
              }
            } else if (action === "details") {
              if (typeof SentinelDownloadScanner !== 'undefined') {
                SentinelDownloadScanner.showDetails(filename).catch(() => {});
              }
            }
            break;

          case "malicious_blocked":
            if (action === "view-quarantine") {
              if (typeof SentinelDownloadScanner !== 'undefined') {
                SentinelDownloadScanner.showQuarantine().catch(() => {});
              }
            } else if (action === "details") {
              if (typeof SentinelDownloadScanner !== 'undefined') {
                SentinelDownloadScanner.showDetails(filename).catch(() => {});
              }
            }
            break;

          case "threat_detected":
            if ((action === "isolate" || action === "auto-isolate") && typeof SentinelThreatResponse !== 'undefined') {
              const targetTab = notifTabId || sender?.tab?.id;
              if (targetTab) {
                await SentinelThreatResponse.isolateTab(targetTab);
              }
            } else if (action === "details") {
              chrome.tabs.create({ url: chrome.runtime.getURL('dashboard.html'), active: true });
            }
            break;
        }
        sendResponse({ ok: true });
      } catch (e) {
        sendResponse({ ok: false, error: e?.message || String(e) });
      }
    })();
    return true;
  }

  /* ── Quarantine Query Handler ───────────────────────────────────────── */
  if (msg.type === "GET_QUARANTINE") {
    (async () => {
      if (typeof SentinelQuarantine !== 'undefined') {
        const list = await SentinelQuarantine.getAll();
        const stats = await SentinelQuarantine.getStats();
        sendResponse({ ok: true, quarantine: list, stats });
      } else {
        sendResponse({ ok: false, error: 'Quarantine module not loaded' });
      }
    })();
    return true;
  }

  /* ── Bypass Site Handler (from blocked.html "Continue with this site") ── */
  // Grants a SINGLE-USE, PER-TAB bypass so the user can visit the site once.
  // The next time they navigate to the same hostname (even in the same tab)
  // the normal scan runs again and the blocked page is shown again.
  // Nothing is written to storage — there is NO permanent allowlist change.
  if (msg.type === "BYPASS_SITE") {
    (async () => {
      try {
        const { url: bypassUrl, hostname } = msg.payload || {};
        // sender.tab.id is the tab that has blocked.html open — the same tab
        // that will navigate to the original URL when "Continue" is clicked.
        const tabId = sender.tab?.id;

        // 1. Add a single-use bypass token for this tab + hostname
        if (tabId && hostname) {
          const bypassKey = `${tabId}:${hostname}`;
          bypassSet.add(bypassKey);
          // Safety net: auto-expire after 10 s in case navigation never fires
          setTimeout(() => bypassSet.delete(bypassKey), 10000);
        }

        // 2. Purge the in-memory URL cache so the scan result is not re-used
        //    immediately after the bypass is consumed on the next visit
        if (bypassUrl && urlCache.has(bypassUrl)) {
          urlCache.delete(bypassUrl);
        }

        // 3. Purge the host-level cache (same reason)
        if (hostname && hostCache.has(hostname)) {
          hostCache.delete(hostname);
        }

        // 4. Sweep any URL cache entries for this hostname
        for (const key of urlCache.keys()) {
          try {
            if (new URL(key).hostname.toLowerCase() === hostname) {
              urlCache.delete(key);
            }
          } catch { /* skip malformed keys */ }
        }

        // 5. Clear the navigation dedup cache for this tab+url so the bypass
        //    navigation is not silently skipped by the 2.5 s dedup window
        if (tabId && bypassUrl) {
          navigationScanCache.delete(`${tabId}:${bypassUrl}`);
        }

        // 6. Cancel any pending suspicious-block alarm for this URL
        if (bypassUrl && chrome.alarms?.getAll) {
          const alarms = await chrome.alarms.getAll();
          const encoded = encodeURIComponent(String(bypassUrl).slice(0, 500));
          const toCancel = alarms
            .filter((a) => String(a.name || "").includes(encoded))
            .map((a) => a.name);
          await Promise.all(toCancel.map((n) => chrome.alarms.clear(n)));
          if (toCancel.length) await chrome.storage.local.remove(toCancel);
        }

        sendResponse({ ok: true });
      } catch (e) {
        sendResponse({ ok: false, error: e?.message || String(e) });
      }
    })();
    return true;
  }

  /* ── Block Site Permanently (from blocked.html "Return to Secure Environment") ── */
  // When the user clicks "Return to Secure Environment", we hard-block the site.
  // Next visit → browser's native ERR_BLOCKED_BY_CLIENT page (no Sentinel page shown).
  // The block persists across browser restarts via sentinel_user_blocked_domains storage.
  if (msg.type === "BLOCK_SITE_PERMANENTLY") {
    (async () => {
      try {
        const { hostname } = msg.payload || {};
        if (!hostname) { sendResponse({ ok: false, error: "No hostname" }); return; }

        // 1. Apply hard DNR session rule immediately — next navigation = ERR_BLOCKED_BY_CLIENT
        await applyHardBlock(hostname);

        // 2. Persist so the rule survives browser restart
        const stored = await chrome.storage.local.get(["sentinel_user_blocked_domains"]);
        const existing = Array.isArray(stored.sentinel_user_blocked_domains)
          ? stored.sentinel_user_blocked_domains
          : [];
        if (!existing.includes(hostname)) {
          existing.push(hostname);
          await chrome.storage.local.set({ sentinel_user_blocked_domains: existing });
        }

        console.log(`[Sentinel AI] User permanently blocked: ${hostname}`);
        sendResponse({ ok: true });
      } catch (e) {
        sendResponse({ ok: false, error: e?.message || String(e) });
      }
    })();
    return true;
  }
});
