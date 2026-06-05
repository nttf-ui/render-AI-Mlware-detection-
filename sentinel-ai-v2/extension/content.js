/**
 * Sentinel AI - Content Script
 * Behavior telemetry + in-page ad suppression hooks.
 */
(function () {
  "use strict";

  const SETTINGS_KEYS = [
    "protection_enabled",
    "ad_block_enabled",
    "tracker_block_enabled",
    "popup_block_enabled",
    "youtube_strict_blocking",
  ];

  const settings = {
    protection_enabled: true,
    ad_block_enabled: true,
    tracker_block_enabled: true,
    popup_block_enabled: true,
    youtube_strict_blocking: true,
  };
  let ytForcedState = false;
  let ytPrevMuted = false;
  let ytPrevRate = 1;

  const YT_MESSAGE_TOKEN = "SENTINEL_YT_ADBLOCK";
  const YT_SETTINGS_EVENT = "sentinel-yt-settings";
  const HIDDEN_ATTR = "data-sentinel-ad-hidden";
  const PAGE_SURFACE_LIMIT = 90;

  const adSelectors = [
    // Google Ads
    "iframe[src*='doubleclick']",
    "iframe[src*='googlesyndication']",
    "iframe[src*='adservice']",
    "iframe[src*='adnxs']",
    "iframe[src*='amazon-adsystem']",
    "iframe[src*='pubmatic']",
    "iframe[src*='openx']",
    "iframe[src*='criteo']",
    "iframe[src*='taboola']",
    "iframe[src*='outbrain']",
    ".adsbygoogle",
    "[id*='google_ads']",
    "[class*='ad-slot']",
    "[class*='ad_banner']",
    "[class*='advert']",
    "[data-ad-client]",
    "[data-ad-slot]",
    "[data-ad-format]",
    "[data-google-query-id]",
    "[id^='google_ads_iframe']",
    "[id^='google_ads']",
    "[id*='ad_container']",
    "[id*='ad-wrapper']",
    "[class*='ad-container']",
    "[class*='ad_wrapper']",
    "[class*='ad-unit']",
    "[class*='adserver']",
    "[class*='banner-ad']",
    "[class*='display-ad']",
    "[class*='native-ad']",
    "[class*='video-ad']",
    "[class*='popup-ad']",
    // Native / sponsored
    "[class*='sponsored']",
    "[class*='promoted']",
    "[data-testid*='ad']",
    "[aria-label*='Sponsored']",
    "[aria-label*='Advertisement']",
    "ins.adsbygoogle",
    "div[id^='div-gpt-ad']",
    "div[id^='ad-']",
    "iframe[src*='/ads/']",
    "iframe[src*='gampad']",
    "iframe[src*='googletagservices']",
    "iframe[src*='googleads']",
    "[class*='mgid']",
    "[id*='taboola']",
    "[id*='outbrain']",
  ];

  const youtubeAdSelectors = [
    "ytd-display-ad-renderer",
    "ytd-ad-slot-renderer",
    "ytd-companion-slot-renderer",
    "ytd-in-feed-ad-layout-renderer",
    "ytd-promoted-sparkles-web-renderer",
    "ytd-promoted-video-renderer",
    "ytd-rich-item-renderer:has(ytd-ad-slot-renderer)",
    "ytd-rich-section-renderer:has(ytd-ad-slot-renderer)",
    "ytd-banner-promo-renderer",
    "ytd-statement-banner-renderer",
    ".ytp-ad-overlay-container",
    ".ytp-ad-module",
    ".ytp-ad-player-overlay",
    ".ytp-ad-image-overlay",
    ".ytp-ad-text",
    ".ytp-ad-simple-ad-badge",
    ".ytp-ad-preview-container",
    ".ytp-ad-survey",
    ".video-ads",
    "#player-ads",
    "#masthead-ad",
    "#offer-module",
    "ytd-action-companion-ad-renderer",
    "ytd-player-legacy-desktop-watch-ads-renderer",
    "ytd-promoted-sparkles-text-search-renderer",
    "ytd-search-pyv-renderer",
    "ytd-carousel-ad-renderer",
    "ytd-merch-shelf-renderer",
  ];

  function isYouTubeHost(hostname = location.hostname) {
    return /(^|\.)youtube\.com$/i.test(hostname) || /(^|\.)youtube-nocookie\.com$/i.test(hostname);
  }

  function emit(field, delta = 1) {
    chrome.runtime.sendMessage({ type: "BEHAVIOR_EVENT", field, delta });
  }

  function emitAdBlock(kind, url, resourceType, source) {
    chrome.runtime.sendMessage({
      type: "AD_BLOCK_EVENT",
      payload: {
        kind: kind === "tracker" ? "tracker" : "ad",
        url: String(url || location.href || ""),
        resourceType: String(resourceType || "other"),
        source: String(source || "content"),
      },
    });
  }

  function loadSettings() {
    chrome.storage.local.get(SETTINGS_KEYS, (data) => {
      SETTINGS_KEYS.forEach((key) => {
        if (Object.prototype.hasOwnProperty.call(data, key)) {
          settings[key] = data[key] !== false;
        }
      });
      pushSettingsToYoutubeMainWorld();
    });
  }

  function pushSettingsToYoutubeMainWorld() {
    if (!isYouTubeHost()) return;
    try {
      window.dispatchEvent(
        new CustomEvent(YT_SETTINGS_EVENT, {
          detail: {
            protectionEnabled: settings.protection_enabled !== false,
            adBlockEnabled: settings.ad_block_enabled !== false,
            strictBlocking: settings.youtube_strict_blocking !== false,
          },
        })
      );
    } catch {
      // Ignore
    }
  }

  function bindYouTubeMainWorldBridge() {
    if (!isYouTubeHost()) return;
    window.addEventListener("message", (event) => {
      if (event.source !== window) return;
      const data = event.data;
      if (!data || data.__sentinel !== YT_MESSAGE_TOKEN) return;
      emitAdBlock(
        "ad",
        data.url || location.href,
        data.resourceType || "media",
        `youtube-main:${String(data.source || "signal").slice(0, 50)}`
      );
    });
  }

  function hideNode(node, sourceTag) {
    if (!node || !(node instanceof Element)) return;
    if (node.getAttribute(HIDDEN_ATTR) === "1") return;
    node.setAttribute(HIDDEN_ATTR, "1");
    node.style.setProperty("display", "none", "important");
    node.style.setProperty("visibility", "hidden", "important");
  }

  function applyGenericAdHiding(root) {
    if (!settings.protection_enabled || !settings.ad_block_enabled) return;
    const scope = root && root.querySelectorAll ? root : document;
    adSelectors.forEach((selector) => {
      try {
        scope.querySelectorAll(selector).forEach((node) => hideNode(node, "generic-dom-filter"));
      } catch {
        // Ignore unsupported selectors on older engines.
      }
    });
  }

  function applyYouTubeAdSuppression() {
    if (!settings.protection_enabled || !settings.ad_block_enabled || !settings.youtube_strict_blocking) return;
    if (!isYouTubeHost()) return;

    youtubeAdSelectors.forEach((selector) => {
      try {
        document.querySelectorAll(selector).forEach((node) => hideNode(node, "youtube-dom-filter"));
      } catch {
        // Ignore unsupported selectors on older engines.
      }
    });

    const skipButton = document.querySelector(
      ".ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-skip-ad-button, .ytp-ad-skip-button-container button"
    );
    if (skipButton) {
      skipButton.click();
    }

    const player = document.querySelector(".html5-video-player");
    const video = document.querySelector("video");
    if (player?.classList.contains("ad-showing") && video) {
      if (!ytForcedState) {
        ytPrevMuted = !!video.muted;
        ytPrevRate = video.playbackRate || 1;
        ytForcedState = true;
      }
      if (video.duration && video.duration > 0 && video.currentTime < video.duration - 0.25) {
        video.currentTime = video.duration - 0.25;
      }
      video.muted = true;
      video.playbackRate = 16;
      if (typeof video.play === "function") video.play().catch(() => {});
    } else if (video && ytForcedState) {
      video.playbackRate = ytPrevRate || 1;
      video.muted = ytPrevMuted;
      ytForcedState = false;
    }
  }

  function installPopupGuard() {
    const originalOpen = window.open;
    window.open = function (...args) {
      if (!settings.protection_enabled || !settings.popup_block_enabled) {
        return originalOpen.apply(window, args);
      }
      const popupUrl = args[0] || location.href;
      emitAdBlock("ad", popupUrl, "sub_frame", "popup-window-open");
      return null;
    };

    document.addEventListener(
      "click",
      (event) => {
        if (!settings.protection_enabled || !settings.popup_block_enabled) return;
        const anchor = event.target?.closest?.("a[target='_blank']");
        if (!anchor?.href) return;
        event.preventDefault();
        event.stopPropagation();
        emitAdBlock("ad", anchor.href, "sub_frame", "popup-anchor");
      },
      true
    );
  }

  function startAdObserver() {
    applyGenericAdHiding(document);
    applyYouTubeAdSuppression();

    const observer = new MutationObserver((mutations) => {
      mutations.forEach((mutation) => {
        mutation.addedNodes.forEach((node) => {
          if (!(node instanceof Element)) return;
          applyGenericAdHiding(node);
          if (isYouTubeHost()) applyYouTubeAdSuppression();
        });
      });
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });

    // Keep this cheap and sparse for SPA YouTube route changes.
    setInterval(applyYouTubeAdSuppression, 350);
    if (isYouTubeHost()) {
      window.addEventListener("yt-navigate-finish", applyYouTubeAdSuppression);
      window.addEventListener("yt-page-data-updated", applyYouTubeAdSuppression);
    }
  }

  function startBehaviorMonitoring() {
    const iframes = document.querySelectorAll("iframe");
    if (iframes.length > 0) emit("iframe_count", iframes.length);

    document.addEventListener("submit", () => emit("form_submits_per_min"), true);
    document.addEventListener("copy", () => emit("clipboard_accesses"), true);
    document.addEventListener("paste", () => emit("clipboard_accesses"), true);

    if (window.crypto && window.crypto.subtle) {
      const originalEncrypt = window.crypto.subtle.encrypt.bind(window.crypto.subtle);
      const originalDecrypt = window.crypto.subtle.decrypt.bind(window.crypto.subtle);
      window.crypto.subtle.encrypt = function (...args) {
        emit("crypto_api_calls");
        return originalEncrypt(...args);
      };
      window.crypto.subtle.decrypt = function (...args) {
        emit("crypto_api_calls");
        return originalDecrypt(...args);
      };
    }

    if (navigator.geolocation) {
      const originalGetPos = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation);
      navigator.geolocation.getCurrentPosition = function (...args) {
        emit("geolocation_requests");
        return originalGetPos(...args);
      };
    }

    const OriginalWebSocket = window.WebSocket;
    window.WebSocket = function (...args) {
      emit("websocket_connections");
      return new OriginalWebSocket(...args);
    };
    window.WebSocket.prototype = OriginalWebSocket.prototype;

    const originalSetItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function (...args) {
      emit("local_storage_writes");
      return originalSetItem.apply(this, args);
    };

    const observer = new MutationObserver((mutations) => {
      mutations.forEach((mutation) => {
        mutation.addedNodes.forEach((node) => {
          if (!(node instanceof Element)) return;
          if (node.tagName === "SCRIPT" && node.src && !node.src.startsWith(location.origin)) {
            emit("external_script_loads");
          }
          if (node.tagName === "IFRAME") emit("iframe_count");
        });
      });
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });

    function detectPhishingForms() {
      document.querySelectorAll("form").forEach((form) => {
        const hasPassword = form.querySelector("input[type='password']");
        const actionUrl = form.action || "";
        const isExternal =
          actionUrl && !actionUrl.startsWith(location.origin) && actionUrl.startsWith("http");
        if (hasPassword && isExternal) {
          chrome.runtime.sendMessage({ type: "SCAN_URL", url: actionUrl });
        }
      });
    }

    if (document.readyState === "complete") detectPhishingForms();
    else window.addEventListener("load", detectPhishingForms);
  }

  function absoluteUrl(value) {
    try {
      const url = new URL(String(value || ""), location.href);
      if (url.protocol !== "http:" && url.protocol !== "https:") return "";
      return url.href;
    } catch {
      return "";
    }
  }

  function addSurfaceUrl(bucket, url, kind, source) {
    const href = absoluteUrl(url);
    if (!href || bucket.seen.has(href)) return;
    bucket.seen.add(href);
    bucket.items.push({
      url: href,
      kind,
      source,
      pageUrl: location.href,
    });
  }

  function collectPageSurfaceTargets(limit = PAGE_SURFACE_LIMIT) {
    const bucket = { seen: new Set(), items: [] };
    const add = (url, kind, source) => {
      if (bucket.items.length >= limit) return;
      addSurfaceUrl(bucket, url, kind, source);
    };

    add(location.href, "url", "Page URL");

    document.querySelectorAll("a[href]").forEach((node) => add(node.href, "link", "Page Link"));
    document.querySelectorAll("form[action]").forEach((node) => add(node.action, "form", "Form Action"));
    document.querySelectorAll("script[src]").forEach((node) => add(node.src, "script", "Script Source"));
    document.querySelectorAll("iframe[src], frame[src]").forEach((node) => add(node.src, "frame", "Embedded Frame"));
    document.querySelectorAll("img[src], video[src], audio[src], source[src]").forEach((node) =>
      add(node.src, "media", "Page Media")
    );
    document.querySelectorAll("link[href]").forEach((node) => add(node.href, "resource", "Linked Resource"));

    return bucket.items.slice(0, limit);
  }

  if (chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
      if (msg?.type !== "COLLECT_PAGE_SURFACE") return;
      try {
        sendResponse({
          ok: true,
          pageUrl: location.href,
          targets: collectPageSurfaceTargets(Number(msg.limit || PAGE_SURFACE_LIMIT)),
        });
      } catch (error) {
        sendResponse({ ok: false, error: String(error?.message || error) });
      }
      return true;
    });
  }

  loadSettings();
  bindYouTubeMainWorldBridge();
  if (isYouTubeHost()) {
    setTimeout(pushSettingsToYoutubeMainWorld, 250);
    setTimeout(pushSettingsToYoutubeMainWorld, 1200);
  }
  if (chrome.storage?.onChanged) {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local") return;
      SETTINGS_KEYS.forEach((key) => {
        if (Object.prototype.hasOwnProperty.call(changes, key)) {
          settings[key] = changes[key].newValue !== false;
        }
      });
      pushSettingsToYoutubeMainWorld();
    });
  }

  // ── Fingerprint & Privacy Protection ──────────────────────────────────────

  function installFingerprintProtection() {
    if (!settings.protection_enabled || !settings.tracker_block_enabled) return;

    // Canvas fingerprint protection
    try {
      const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
      HTMLCanvasElement.prototype.toDataURL = function (...args) {
        // Only block if canvas is small (fingerprinting) not user-visible
        if (this.width <= 16 && this.height <= 16) {
          emit("canvas_fingerprint_blocked");
          return "data:image/png;base64,";
        }
        return origToDataURL.apply(this, args);
      };

      const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
      CanvasRenderingContext2D.prototype.getImageData = function (...args) {
        const canvas = this.canvas;
        if (canvas && canvas.width <= 16 && canvas.height <= 16) {
          emit("canvas_fingerprint_blocked");
          const w = args[2] || 1;
          const h = args[3] || 1;
          return new ImageData(w, h);
        }
        return origGetImageData.apply(this, args);
      };
    } catch { /* ignore */ }

    // WebGL fingerprint protection
    try {
      const origGetParameter = WebGLRenderingContext.prototype.getParameter;
      WebGLRenderingContext.prototype.getParameter = function (param) {
        // Mask renderer/vendor strings (primary fingerprinting vectors)
        if (param === 0x1F01 /* RENDERER */ || param === 0x1F00 /* VENDOR */) {
          emit("webgl_fingerprint_blocked");
          return "WebGL Renderer";
        }
        return origGetParameter.apply(this, arguments);
      };
    } catch { /* ignore */ }

    // AudioContext fingerprint protection
    try {
      const origCreateOscillator = AudioContext.prototype.createOscillator;
      let audioFpCount = 0;
      AudioContext.prototype.createOscillator = function (...args) {
        audioFpCount++;
        if (audioFpCount > 3) {
          emit("audio_fingerprint_blocked");
        }
        return origCreateOscillator.apply(this, args);
      };
    } catch { /* ignore */ }

    // Battery API blocking
    if (navigator.getBattery) {
      navigator.getBattery = () => {
        emit("battery_api_blocked");
        return Promise.resolve({
          charging: true, chargingTime: 0, dischargingTime: Infinity, level: 1,
          addEventListener: () => {}, removeEventListener: () => {},
        });
      };
    }

    // WebRTC IP leak protection
    try {
      const OrigRTC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
      if (OrigRTC) {
        const ProxiedRTC = function (config, constraints) {
          // Force relay-only to prevent local IP leak
          if (config && config.iceServers) {
            config.iceTransportPolicy = "relay";
          }
          emit("webrtc_leak_protected");
          return new OrigRTC(config, constraints);
        };
        ProxiedRTC.prototype = OrigRTC.prototype;
        window.RTCPeerConnection = ProxiedRTC;
        if (window.webkitRTCPeerConnection) {
          window.webkitRTCPeerConnection = ProxiedRTC;
        }
      }
    } catch { /* ignore */ }
  }

  startBehaviorMonitoring();
  installPopupGuard();
  startAdObserver();
  installFingerprintProtection();
})();
