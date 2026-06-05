/**
 * Sentinel AI — Auth Pages Script (auth-pages.js)
 * Handles Login, Sign Up, and Google OAuth flows.
 * Works with login.html and signup.html.
 */

const AUTH_PAGE = {
  // Google OAuth Client ID — must match the one configured in Google Cloud Console
  // and in backend/.env (GOOGLE_OAUTH_CLIENT_ID)
  GOOGLE_CLIENT_ID: "124810329714-i1t5sdp5rdst81r1bg4avaumcabk6arm.apps.googleusercontent.com",
};

function byId(id) {
  return document.getElementById(id);
}

function showError(message) {
  const el = byId("auth-error");
  if (!el) return;
  el.textContent = message;
  el.style.display = "block";
}

function hideError() {
  const el = byId("auth-error");
  if (!el) return;
  el.style.display = "none";
}

function showSuccess(message) {
  const el = byId("auth-success");
  if (!el) return;
  el.textContent = message;
  el.style.display = "block";
}

function hideSuccess() {
  const el = byId("auth-success");
  if (!el) return;
  el.style.display = "none";
}

function toggleLoading(button, loading, text) {
  if (!button) return;
  button.disabled = loading;
  if (loading) {
    button.innerHTML = `<span class="btn-spinner"></span>${text === "Continue with Google" ? "Connecting…" : "Please wait…"}`;
  } else {
    // Restore the button content depending on type
    if (text === "Continue with Google") {
      button.innerHTML = `<svg class="google-icon" viewBox="0 0 24 24" style="width:18px;height:18px;">
        <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1z"/>
        <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
        <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"/>
        <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/>
      </svg>Continue with Google`;
    } else {
      button.textContent = text;
    }
  }
}

function goHome() {
  window.location.href = "popup.html";
}

function openUrl(url) {
  if (globalThis.chrome?.tabs?.create) {
    chrome.tabs.create({ url });
    return;
  }
  window.open(url, "_blank", "noopener");
}

/**
 * Obtain Google user info via Chrome Identity API (getAuthToken).
 * Routes through the background service worker which handles:
 * 1. chrome.identity.getAuthToken() → gets access token
 * 2. Fetches user info from Google's userinfo API
 * 3. Returns { accessToken, userInfo: { email, name, picture, email_verified } }
 */
async function googleOAuthLogin() {
  // Run auth flow in background service worker (has access to chrome.identity)
  if (!globalThis.chrome?.runtime?.sendMessage) {
    throw new Error("Chrome runtime is not available. Open this page from the loaded extension.");
  }

  const response = await new Promise((resolve) => {
    chrome.runtime.sendMessage(
      { type: "AUTH_GOOGLE_START", clientId: AUTH_PAGE.GOOGLE_CLIENT_ID },
      (res) => {
        if (chrome.runtime?.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message || "Extension runtime error." });
          return;
        }
        resolve(res || { ok: false, error: "No response from extension background." });
      }
    );
  });

  if (!response?.ok) {
    throw new Error(response?.error || "Google sign-in failed.");
  }

  if (!response.userInfo?.email) {
    throw new Error("Google account email not available.");
  }

  return {
    accessToken: response.accessToken,
    userInfo: response.userInfo,
  };
}

async function runGoogleLogin(btn) {
  hideError();
  toggleLoading(btn, true, "Continue with Google");
  try {
    const { accessToken, userInfo } = await googleOAuthLogin();
    // Send to backend for user creation/login
    await SENTINEL_API.loginWithGoogle(accessToken, userInfo);
    goHome();
  } catch (err) {
    showError(err?.message || "Google login failed. Please try again.");
  } finally {
    toggleLoading(btn, false, "Continue with Google");
  }
}

/**
 * Password strength evaluator.
 * Returns { score: 0-4, label, color }
 */
function evaluatePasswordStrength(password) {
  let score = 0;
  if (password.length >= 6) score++;
  if (password.length >= 10) score++;
  if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score++;
  if (/\d/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;

  const levels = [
    { width: "0%", color: "transparent" },
    { width: "20%", color: "#ff4444" },
    { width: "40%", color: "#ffa500" },
    { width: "60%", color: "#ffdd00" },
    { width: "80%", color: "#47d6ff" },
    { width: "100%", color: "#39ff14" },
  ];
  return levels[Math.min(score, 5)];
}

// ── DOMContentLoaded ────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  let mode = document.body.dataset.mode || "login";
  const formBtn = byId("auth-submit");
  const googleBtn = byId("google-submit");
  const togglePasswordBtn = byId("toggle-password");
  const passwordInput = byId("auth-password");
  const strengthFill = byId("strength-fill");
  const passwordGroup = byId("password-group");
  const forgotLink = byId("forgot-password-link");
  const backLoginLink = byId("back-login-link");
  const signupRow = byId("signup-row");
  const backLoginRow = byId("back-login-row");
  const subtitle = byId("auth-subtitle");
  const openGmailBtn = byId("open-gmail-btn");

  function setForgotMode(enabled) {
    if (document.body.dataset.mode !== "login") return;
    mode = enabled ? "forgot" : "login";
    hideError();
    hideSuccess();
    if (passwordGroup) passwordGroup.style.display = enabled ? "none" : "";
    if (googleBtn) googleBtn.style.display = "";
    if (forgotLink) forgotLink.parentElement.style.display = enabled ? "none" : "";
    if (signupRow) signupRow.style.display = enabled ? "none" : "";
    if (backLoginRow) backLoginRow.style.display = enabled ? "" : "none";
    if (openGmailBtn) openGmailBtn.style.display = "none";
    if (subtitle) {
      subtitle.textContent = enabled
        ? "Open Google Account Recovery for your Gmail, then sign in again"
        : "Sign in to activate Sentinel AI protection";
    }
    if (formBtn) formBtn.textContent = enabled ? "Open Google Recovery" : "Sign In";
    if (passwordInput) passwordInput.value = "";
    byId("auth-email")?.focus();
  }

  // Google sign-in button
  if (googleBtn) {
    googleBtn.addEventListener("click", () => runGoogleLogin(googleBtn));
  }

  if (forgotLink) {
    forgotLink.addEventListener("click", (e) => {
      e.preventDefault();
      setForgotMode(true);
    });
  }

  if (backLoginLink) {
    backLoginLink.addEventListener("click", (e) => {
      e.preventDefault();
      setForgotMode(false);
    });
  }

  if (openGmailBtn) {
    openGmailBtn.addEventListener("click", () => {
      const email = byId("auth-email")?.value?.trim() || "";
      const recoveryUrl = email
        ? `https://accounts.google.com/signin/recovery?Email=${encodeURIComponent(email)}`
        : "https://accounts.google.com/signin/recovery";
      openUrl(recoveryUrl);
    });
  }

  // Password visibility toggle
  if (togglePasswordBtn && passwordInput) {
    togglePasswordBtn.addEventListener("click", () => {
      const isPassword = passwordInput.type === "password";
      passwordInput.type = isPassword ? "text" : "password";
      const icon = togglePasswordBtn.querySelector(".material-symbols-outlined");
      if (icon) icon.textContent = isPassword ? "visibility" : "visibility_off";
    });
  }

  // Password strength meter (signup only)
  if (mode === "signup" && passwordInput && strengthFill) {
    passwordInput.addEventListener("input", () => {
      const strength = evaluatePasswordStrength(passwordInput.value);
      strengthFill.style.width = strength.width;
      strengthFill.style.background = strength.color;
    });
  }

  // Allow Enter key to submit
  const emailInput = byId("auth-email");
  const nameInput = byId("auth-name");
  [emailInput, passwordInput, nameInput].forEach((input) => {
    if (!input) return;
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        if (formBtn) formBtn.click();
      }
    });
  });

  // Form submission
  if (!formBtn) return;
  formBtn.addEventListener("click", async (e) => {
    e.preventDefault();
    hideError();
    const email = byId("auth-email")?.value?.trim() || "";
    const password = byId("auth-password")?.value || "";
    const name = byId("auth-name")?.value?.trim() || "";

    // Validation
    if (!email) {
      showError("Please enter your email address.");
      byId("auth-email")?.focus();
      return;
    }
    if (!email.includes("@") || !email.includes(".")) {
      showError("Please enter a valid email address.");
      byId("auth-email")?.focus();
      return;
    }
    if (mode === "forgot") {
      openUrl(`https://accounts.google.com/signin/recovery?Email=${encodeURIComponent(email)}`);
      showSuccess("Google Account Recovery opened. After updating your Gmail password, return here and Continue with Google.");
      if (openGmailBtn) openGmailBtn.style.display = "block";
      return;
    }
    if (!password) {
      showError("Please enter your password.");
      byId("auth-password")?.focus();
      return;
    }
    if (mode === "signup") {
      if (!name) {
        showError("Please enter your full name.");
        byId("auth-name")?.focus();
        return;
      }
      if (name.length < 2) {
        showError("Name must be at least 2 characters.");
        byId("auth-name")?.focus();
        return;
      }
      if (password.length < 6) {
        showError("Password must be at least 6 characters.");
        byId("auth-password")?.focus();
        return;
      }
    }

    const buttonLabel = mode === "signup" ? "Create Account" : "Sign In";
    toggleLoading(formBtn, true, buttonLabel);
    try {
      if (mode === "signup") {
        await SENTINEL_API.signup(name, email, password);
      } else {
        await SENTINEL_API.login(email, password);
      }
      goHome();
    } catch (err) {
      showError(err?.message || "Authentication failed. Please try again.");
    } finally {
      toggleLoading(formBtn, false, buttonLabel);
    }
  });
});
