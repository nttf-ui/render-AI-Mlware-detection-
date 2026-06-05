/**
 * Sentinel AI - User Profile Page
 */
document.addEventListener("DOMContentLoaded", () => {
  if (typeof chrome === "undefined" || !chrome.storage?.local) return;

  const byId = (id) => document.getElementById(id);
  const setText = (id, value) => {
    const node = byId(id);
    if (node) node.textContent = value;
  };

  const PROFILE_DEFAULTS = {
    profile_name: "Guest User",
    profile_email: "Not logged in",
    profile_picture: "",
    profile_last_login: "-",
    profile_logged_in: false,
    profile_plan: "free",
  };

  const AVATAR_FALLBACK = "https://lh3.googleusercontent.com/aida-public/AB6AXuDryGJKouGomZjF2_EWu-BcKxF25yWC3bxX9buZfbeIIXi2fjo2i7FcbVoMYYcs5tLK93JkHqipZoBVvXoopDW_xAvO5wP2_WwkrUoR2XaSkPjkAkEDyd69C8m6rf4UQKr5Gv5SAAs1kvLii_FptwO7Yy-jre2h1DQJOMckkg4yl5pT7cOfxq5y-zLSoqRRTZ85Sky0SEKofU5TZRmOZWrq79dBAwQv5T4CJd5e5arcoqsNVFacQZou7jJra83YYJ3niYsF7y-eJg8";

  function openLoginPage() {
    window.location.href = "login.html";
  }

  function render(profile) {
    setText("profile-name", profile.profile_name || "Guest User");
    setText("profile-email", profile.profile_email || "Not logged in");
    setText("account-username", profile.profile_name || "Guest User");
    setText("account-email", profile.profile_email || "Not logged in");
    setText("last-login", profile.profile_last_login || "-");
    const avatar = profile.profile_picture || AVATAR_FALLBACK;
    const mainAvatar = byId("profile-avatar-main");
    const headerAvatar = byId("profile-avatar-header");
    if (mainAvatar) mainAvatar.src = avatar;
    if (headerAvatar) headerAvatar.src = avatar;

    const planEl = byId("profile-plan");
    if (planEl) planEl.textContent = (profile.profile_plan || "free").toUpperCase();

    const loggedIn = profile.profile_logged_in === true;
    const editBtn = byId("edit-profile-btn");
    const passwordBtn = byId("password-change-btn");
    const logoutBtn = byId("profile-logout-btn");
    const loginBtn = byId("profile-login-btn");

    if (editBtn) editBtn.style.display = loggedIn ? "" : "none";
    if (passwordBtn) passwordBtn.style.display = loggedIn ? "" : "none";
    if (logoutBtn) logoutBtn.style.display = loggedIn ? "" : "none";
    if (loginBtn) loginBtn.style.display = loggedIn ? "none" : "";
  }

  function loadProfile() {
    chrome.storage.local.get(Object.keys(PROFILE_DEFAULTS), (stored) => {
      const profile = { ...PROFILE_DEFAULTS, ...stored };
      render(profile);
    });
  }

  function loadProfileStats() {
    const keys = ["threats_blocked", "ads_blocked_total", "trackers_blocked_total", "ads_trackers_blocked"];
    chrome.storage.local.get(keys, (stats) => {
      const threats = Number(stats.threats_blocked || 0);
      const adsTrackers = Number(
        stats.ads_trackers_blocked ??
        (Number(stats.ads_blocked_total || 0) + Number(stats.trackers_blocked_total || 0))
      );
      setText("profile-threats-blocked", threats.toLocaleString());
      setText("profile-ads-trackers-blocked", adsTrackers.toLocaleString());
    });
  }

  loadProfile();
  loadProfileStats();

  const loginBtn = byId("profile-login-btn");
  if (loginBtn) loginBtn.addEventListener("click", openLoginPage);

  const editBtn = byId("edit-profile-btn");
  if (editBtn) {
    editBtn.addEventListener("click", async () => {
      const newName = prompt("Enter new profile name:");
      if (newName === null || !newName.trim()) return;
      try {
        const result = await SENTINEL_API.updateProfile({ name: newName.trim() });
        if (result.status === "ok") {
          chrome.storage.local.set({ profile_name: result.user.name }, () => loadProfile());
        }
      } catch {
        chrome.storage.local.set({ profile_name: newName.trim() }, () => loadProfile());
      }
    });
  }

  const passwordBtn = byId("password-change-btn");
  if (passwordBtn) {
    passwordBtn.addEventListener("click", async () => {
      const oldPassword = prompt("Enter current password:");
      if (oldPassword === null) return;
      const newPassword = prompt("Enter new password (min 6 characters):");
      if (newPassword === null) return;
      if (newPassword.length < 6) {
        alert("Password must be at least 6 characters.");
        return;
      }
      try {
        const result = await SENTINEL_API.updateProfile({
          old_password: oldPassword,
          password: newPassword,
        });
        if (result.status === "ok") alert("Password changed successfully.");
      } catch (err) {
        alert(err.message || "Password change failed.");
      }
    });
  }

  const logoutBtn = byId("profile-logout-btn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", async () => {
      await SENTINEL_API.logout();
      chrome.storage.local.set({
        profile_name: PROFILE_DEFAULTS.profile_name,
        profile_email: PROFILE_DEFAULTS.profile_email,
        profile_picture: "",
        profile_logged_in: false,
        profile_last_login: new Date().toLocaleString(),
      }, () => {
        loadProfile();
        window.location.href = "login.html";
      });
    });
  }
});
