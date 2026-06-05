const SentinelUI = (() => {
  const byId = (id) => document.getElementById(id);
  const hasRuntime = () => typeof chrome !== "undefined" && !!chrome.runtime?.sendMessage;
  const PROFILE_DEFAULTS = {
    profile_name: "Guest User",
    profile_picture: "",
    profile_last_login: "-",
  };

  function timeoutSignal(ms) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), ms);
    return {
      signal: controller.signal,
      clear: () => clearTimeout(timer),
    };
  }

  async function pingBackend() {
    const timeout = timeoutSignal(2000);
    try {
      const r = await fetch("http://127.0.0.1:8000/health", { signal: timeout.signal });
      return r.ok;
    } catch {
      return false;
    } finally {
      timeout.clear();
    }
  }

  function setBackendBadge(online) {
    const indicator = byId("backend-indicator");
    const label = byId("backend-label");
    if (indicator) indicator.style.background = online ? "#39ff14" : "#ff4444";
    if (label) {
      label.textContent = online ? "System Protected" : "Backend Offline";
      label.style.color = online ? "#39ff14" : "#ffb4ab";
    }
    window.dispatchEvent(new CustomEvent("sentinel-backend-status", { detail: { online } }));
  }

  function applyProfileLabels(data = {}) {
    const name = data.profile_name || PROFILE_DEFAULTS.profile_name;
    const picture = data.profile_picture || "";
    const profileLinks = Array.from(document.querySelectorAll('a[href="user_profile.html"]'));
    profileLinks.forEach((link) => {
      const title = link.querySelector("p:first-child");
      const subtitle = link.querySelector("p:last-child");
      const avatar = link.querySelector("img");
      if (title) title.textContent = name;
      if (subtitle && subtitle !== title) subtitle.remove();
      if (avatar && picture) avatar.src = picture;
    });
  }

  function loadProfileLabels() {
    if (!runtimeStorage()) {
      applyProfileLabels(PROFILE_DEFAULTS);
      return;
    }
    chrome.storage.local.get(Object.keys(PROFILE_DEFAULTS), (data) => {
      applyProfileLabels({ ...PROFILE_DEFAULTS, ...data });
    });

    if (chrome.storage?.onChanged) {
      chrome.storage.onChanged.addListener((changes, area) => {
        if (area !== "local") return;
        if (!changes.profile_name && !changes.profile_picture) return;
        const next = {
          profile_name: changes.profile_name?.newValue || null,
          profile_picture: changes.profile_picture?.newValue || null,
        };
        applyProfileLabels(next);
      });
    }
  }

  function runtimeStorage() {
    return typeof chrome !== "undefined" && chrome.storage?.local;
  }

  function enforceAuthGate() {
    if (!runtimeStorage()) return;
    const path = (window.location.pathname || "").toLowerCase();
    // Don't redirect login/signup/popup pages — popup handles its own auth UI
    const isExempt = path.endsWith("/login.html") || path.endsWith("/signup.html") || path.endsWith("/popup.html");
    if (isExempt) return;
    chrome.storage.local.get(["profile_logged_in", "auth_token"], (data) => {
      const loggedIn = data?.profile_logged_in === true && !!data?.auth_token;
      if (!loggedIn) {
        window.location.href = "login.html";
      }
    });
  }

  function getStats() {
    return new Promise((resolve) => {
      if (!hasRuntime()) {
        resolve({});
        return;
      }
      chrome.runtime.sendMessage({ type: "GET_STATS" }, (res) => resolve(res?.data || {}));
    });
  }

  function getSettings() {
    return new Promise((resolve) => {
      if (!hasRuntime()) {
        resolve({});
        return;
      }
      chrome.runtime.sendMessage({ type: "GET_SETTINGS" }, (res) => resolve(res?.settings || {}));
    });
  }

  async function init() {
    enforceAuthGate();
    const online = await pingBackend();
    setBackendBadge(online);
    loadProfileLabels();
  }

  return { init, getStats, getSettings, pingBackend, hasRuntime };
})();

document.addEventListener("DOMContentLoaded", () => {
  SentinelUI.init();
});
