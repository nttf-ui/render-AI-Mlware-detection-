/**
 * Sentinel AI - YouTube Main-World Guard
 * Aggressive ad suppression for YouTube playback flow.
 */
(function () {
  "use strict";

  if (window.__sentinelYtMainworldLoaded) return;
  Object.defineProperty(window, "__sentinelYtMainworldLoaded", {
    value: true,
    configurable: false,
    enumerable: false,
    writable: false,
  });

  const MESSAGE_TOKEN = "SENTINEL_YT_ADBLOCK";
  const SETTINGS_EVENT = "sentinel-yt-settings";

  const AD_KEYS = new Set([
    "adplacements",
    "playerads",
    "adslots",
    "adbreakheartbeatparams",
    "adbreakparams",
    "adslotrenderingdata",
    "adsignals",
    "adtargeting",
    "adloggingdata",
    "ad3module",
    "instreamadplayerconfig",
    "adplacementconfig",
    "enforcementmessageviewmodel",
    "adblockmessageviewmodel",
    "adbreakservice",
    "adparams",
    "adpreroll",
    "advideoid",
    "adunitpath",
    "adtagparameters",
    "adbreakmetadata",
    "adimpressiondata",
    "adengagementpanel",
    "paidcontentoverlay",
  ]);

  const KEY_PATTERN = /(^|_)(adplacements?|playerads?|adslots?|adbreak|adsignals?|adblock|adparams|adpreroll|adtag|adimpression|paidcontent)($|_)/i;
  const URL_HINT_PATTERN =
    /(\/youtubei\/v1\/player|\/youtubei\/v1\/next|\/youtubei\/v1\/browse|\/api\/stats\/ads|\/pagead\/|\/get_midroll_info|adformat=|ad_break)/i;

  const DIALOG_TEXT_PATTERN = /(ad blockers?|premium|interruptions?|not allowed)/i;

  let protectionEnabled = true;
  let adBlockEnabled = true;
  let strictBlocking = true;
  let lastEmitAt = 0;

  let forcedVideoState = false;
  let previousRate = 1;
  let previousMuted = false;

  function enabled() {
    return protectionEnabled && adBlockEnabled && strictBlocking;
  }

  function emit(source) {
    if (!enabled()) return;
    const now = Date.now();
    if (now - lastEmitAt < 180) return;
    lastEmitAt = now;
    window.postMessage(
      {
        __sentinel: MESSAGE_TOKEN,
        kind: "ad",
        source: String(source || "youtube-mainworld"),
        url: location.href,
        resourceType: "media",
        at: now,
      },
      "*"
    );
  }

  function isObject(value) {
    return !!value && typeof value === "object";
  }

  function normalizeAdFields(obj) {
    if (!isObject(obj)) return false;
    let touched = false;
    const fields = [
      "adPlacements",
      "playerAds",
      "adSlots",
      "adBreakHeartbeatParams",
      "adBreakParams",
      "adSlotRenderingData",
      "adSignals",
      "adTargeting",
      "adLoggingData",
      "adPlacementsSlotData",
      "instreamAdPlayerConfig",
      "adPlacementConfig",
      "adParams",
      "adPreroll",
      "adTagParameters",
      "adVideoId",
      "adUnitPath",
      "adBreakMetadata",
      "adImpressionData",
      "paidContentOverlay",
    ];
    for (let i = 0; i < fields.length; i += 1) {
      const key = fields[i];
      if (!Object.prototype.hasOwnProperty.call(obj, key)) continue;
      const value = obj[key];
      touched = true;
      if (Array.isArray(value)) obj[key] = [];
      else if (isObject(value)) obj[key] = {};
      else obj[key] = null;
    }
    return touched;
  }

  function pruneInPlace(root) {
    if (!enabled() || !isObject(root)) return false;

    const queue = [root];
    const seen = new WeakSet();
    let touched = false;

    while (queue.length > 0) {
      const current = queue.pop();
      if (!isObject(current) || seen.has(current)) continue;
      seen.add(current);

      if (Array.isArray(current)) {
        for (let i = 0; i < current.length; i += 1) {
          if (isObject(current[i])) queue.push(current[i]);
        }
        continue;
      }

      if (normalizeAdFields(current)) touched = true;

      const keys = Object.keys(current);
      for (let i = 0; i < keys.length; i += 1) {
        const key = keys[i];
        const lowered = key.toLowerCase();
        const value = current[key];
        const shouldPrune = AD_KEYS.has(lowered) || KEY_PATTERN.test(lowered);

        if (shouldPrune) {
          touched = true;
          if (Array.isArray(value)) current[key] = [];
          else if (isObject(value)) current[key] = {};
          else current[key] = null;
          continue;
        }

        if (isObject(value)) queue.push(value);
      }
    }

    return touched;
  }

  function patchKnownWindowProperty(propName, sourceTag) {
    let captured = window[propName];
    if (pruneInPlace(captured)) emit(sourceTag);

    try {
      Object.defineProperty(window, propName, {
        configurable: true,
        enumerable: true,
        get() {
          return captured;
        },
        set(nextValue) {
          captured = nextValue;
          if (pruneInPlace(captured)) emit(sourceTag);
        },
      });
    } catch {
      // Ignore non-configurable properties.
    }
  }

  function patchPlayerApi() {
    const player = document.getElementById("movie_player");
    if (!player) return;

    try {
      if (typeof player.getPlayerResponse === "function") {
        const response = player.getPlayerResponse();
        if (pruneInPlace(response)) emit("player-response-prune");
      }
    } catch {
      // Ignore player API race.
    }

    const response = window.ytInitialPlayerResponse;
    if (pruneInPlace(response)) emit("initial-player-response-prune");
  }

  function parseMaybeJsonText(text) {
    if (typeof text !== "string") return null;
    const trimmed = text.trim();
    if (!trimmed) return null;

    let prefix = "";
    let payload = trimmed;
    if (trimmed.startsWith(")]}'")) {
      const cut = trimmed.indexOf("\n");
      if (cut >= 0) {
        prefix = trimmed.slice(0, cut + 1);
        payload = trimmed.slice(cut + 1).trim();
      }
    }

    if (!(payload.startsWith("{") || payload.startsWith("["))) return null;

    try {
      return {
        prefix,
        parsed: JSON.parse(payload),
      };
    } catch {
      return null;
    }
  }

  function rewriteJsonText(text, sourceTag) {
    const decoded = parseMaybeJsonText(text);
    if (!decoded) return null;

    if (!pruneInPlace(decoded.parsed)) return null;
    emit(sourceTag);
    return decoded.prefix + JSON.stringify(decoded.parsed);
  }

  function patchJsonParse() {
    const original = JSON.parse;
    JSON.parse = function (...args) {
      const parsed = original.apply(this, args);
      if (pruneInPlace(parsed)) emit("json-parse-prune");
      return parsed;
    };
  }

  function patchResponseJson() {
    if (typeof Response === "undefined" || !Response.prototype?.json) return;
    const original = Response.prototype.json;
    Response.prototype.json = async function (...args) {
      const data = await original.apply(this, args);
      const url = String(this?.url || "");
      if (URL_HINT_PATTERN.test(url) && pruneInPlace(data)) {
        emit("response-json-prune");
      }
      return data;
    };
  }

  function patchFetch() {
    if (typeof window.fetch !== "function") return;
    const original = window.fetch;

    window.fetch = async function (...args) {
      const requestUrl =
        typeof args[0] === "string"
          ? args[0]
          : args[0] && typeof args[0].url === "string"
          ? args[0].url
          : "";

      const response = await original.apply(this, args);
      if (!enabled() || !URL_HINT_PATTERN.test(requestUrl)) return response;

      try {
        const contentType = String(response.headers?.get("content-type") || "");
        if (!/json|javascript|text|plain/i.test(contentType)) return response;

        const bodyText = await response.text();
        const rewritten = rewriteJsonText(bodyText, "fetch-response-prune");
        if (!rewritten || rewritten === bodyText) return response;

        return new Response(rewritten, {
          status: response.status,
          statusText: response.statusText,
          headers: response.headers,
        });
      } catch {
        return response;
      }
    };
  }

  function patchXhr() {
    if (typeof XMLHttpRequest === "undefined") return;
    const originalOpen = XMLHttpRequest.prototype.open;
    const originalSend = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = function (method, url, ...rest) {
      this.__sentinelUrl = typeof url === "string" ? url : "";
      return originalOpen.call(this, method, url, ...rest);
    };

    XMLHttpRequest.prototype.send = function (...args) {
      if (enabled() && URL_HINT_PATTERN.test(String(this.__sentinelUrl || ""))) {
        this.addEventListener(
          "readystatechange",
          function () {
            if (this.readyState !== 4) return;
            try {
              const rewritten = rewriteJsonText(this.responseText, "xhr-response-prune");
              if (!rewritten) return;
              Object.defineProperty(this, "responseText", { configurable: true, value: rewritten });
              Object.defineProperty(this, "response", { configurable: true, value: rewritten });
            } catch {
              // Ignore if responseText is non-overridable.
            }
          },
          true
        );
      }
      return originalSend.apply(this, args);
    };
  }

  function isAdPlaybackActive() {
    const rootPlayer = document.querySelector(".html5-video-player");
    if (rootPlayer?.classList?.contains("ad-showing")) return true;
    if (rootPlayer?.classList?.contains("ad-interrupting")) return true;
    if (rootPlayer?.classList?.contains("ad-created")) return true;
    if (document.querySelector(".ytp-ad-player-overlay")) return true;
    if (document.querySelector(".ytp-ad-text, .ytp-ad-simple-ad-badge, .ytp-ad-preview-container")) return true;
    return false;
  }

  function hideAdDom() {
    if (!enabled()) return;
    const selectors = [
      "ytd-display-ad-renderer",
      "ytd-ad-slot-renderer",
      "ytd-companion-slot-renderer",
      "ytd-in-feed-ad-layout-renderer",
      "ytd-promoted-sparkles-web-renderer",
      "ytd-promoted-video-renderer",
      "ytd-action-companion-ad-renderer",
      ".video-ads",
      ".ytp-ad-overlay-container",
      ".ytp-ad-module",
      ".ytp-ad-player-overlay",
      ".ytp-ad-image-overlay",
      ".ytp-ad-text",
      ".ytp-ad-simple-ad-badge",
      ".ytp-ad-preview-container",
      ".ytp-ad-survey",
      "#player-ads",
      "#masthead-ad",
      "#offer-module",
      "ytd-player-legacy-desktop-watch-ads-renderer",
      "ytd-promoted-sparkles-text-search-renderer",
      "ytd-search-pyv-renderer",
      "ytd-carousel-ad-renderer",
    ];
    for (let i = 0; i < selectors.length; i += 1) {
      document.querySelectorAll(selectors[i]).forEach((node) => {
        if (!node || !node.style) return;
        node.style.setProperty("display", "none", "important");
        node.style.setProperty("visibility", "hidden", "important");
        node.style.setProperty("opacity", "0", "important");
      });
    }
  }

  function closeAntiAdblockDialogs() {
    if (!enabled()) return;
    const dialogs = document.querySelectorAll(
      "tp-yt-paper-dialog, ytd-enforcement-message-view-model, ytd-popup-container tp-yt-paper-dialog"
    );

    dialogs.forEach((dialog) => {
      const text = String(dialog.textContent || "").toLowerCase();
      if (!DIALOG_TEXT_PATTERN.test(text)) return;

      dialog.querySelectorAll("button, tp-yt-paper-button").forEach((btn) => {
        const label = String(btn.textContent || "").toLowerCase();
        if (/close|dismiss|not now|cancel|ok|got it|continue/i.test(label)) {
          try {
            btn.click();
          } catch {
            // Ignore click race.
          }
        }
      });

      if (dialog.style) {
        dialog.style.setProperty("display", "none", "important");
        dialog.style.setProperty("visibility", "hidden", "important");
      }
      emit("anti-adblock-dialog-close");
    });
  }

  function hardSkipCurrentAd() {
    if (!enabled()) return;

    const player = document.getElementById("movie_player");
    const video = document.querySelector("video");
    const skipButtons = document.querySelectorAll(
      ".ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-skip-ad-button, .ytp-ad-skip-button-container button, button[class*='skip'][class*='ad']"
    );

    skipButtons.forEach((button) => {
      try {
        button.click();
      } catch {
        // Ignore
      }
      emit("skip-button-click");
    });

    if (!video) return;

    const adActive = isAdPlaybackActive();
    if (!adActive) {
      if (forcedVideoState) {
        try {
          video.playbackRate = previousRate || 1;
          video.muted = previousMuted;
        } catch {
          // Ignore restore race.
        }
        forcedVideoState = false;
      }
      return;
    }

    if (!forcedVideoState) {
      previousRate = video.playbackRate || 1;
      previousMuted = !!video.muted;
      forcedVideoState = true;
    }

    try {
      if (typeof player?.skipAd === "function") player.skipAd();
    } catch {
      // Ignore
    }

    try {
      if (typeof player?.seekTo === "function") player.seekTo(Number.MAX_SAFE_INTEGER, true);
    } catch {
      // Ignore
    }

    try {
      if (Number.isFinite(video.duration) && video.duration > 0) {
        video.currentTime = Math.max(video.currentTime, video.duration - 0.04);
      } else {
        video.currentTime = 1e9;
      }
      video.playbackRate = 16;
      video.muted = true;
      video.play();
      emit("ad-showing-fast-forward");
    } catch {
      // Ignore
    }
  }

  function hardCleanupPass() {
    patchPlayerApi();
    hideAdDom();
    closeAntiAdblockDialogs();
    hardSkipCurrentAd();
  }

  function startPlayerLoop() {
    hardCleanupPass();
    setInterval(hardCleanupPass, 120);

    window.addEventListener("yt-navigate-finish", hardCleanupPass);
    window.addEventListener("yt-page-data-updated", hardCleanupPass);
  }

  window.addEventListener(
    SETTINGS_EVENT,
    (event) => {
      const detail = event && event.detail ? event.detail : {};
      protectionEnabled = detail.protectionEnabled !== false;
      adBlockEnabled = detail.adBlockEnabled !== false;
      strictBlocking = detail.strictBlocking !== false;
    },
    { passive: true }
  );

  patchKnownWindowProperty("ytInitialPlayerResponse", "window-property-prune");
  patchKnownWindowProperty("playerResponse", "window-property-prune");
  patchKnownWindowProperty("ytInitialData", "window-property-prune");
  patchJsonParse();
  patchResponseJson();
  patchFetch();
  patchXhr();
  startPlayerLoop();
})();
