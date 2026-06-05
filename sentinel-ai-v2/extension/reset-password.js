function byId(id) {
  return document.getElementById(id);
}

function showMessage(id, message) {
  const el = byId(id);
  if (!el) return;
  el.textContent = message;
  el.style.display = "block";
}

function hideMessages() {
  ["auth-error", "auth-success"].forEach((id) => {
    const el = byId(id);
    if (!el) return;
    el.textContent = "";
    el.style.display = "none";
  });
}

function setLoading(button, loading) {
  if (!button) return;
  button.disabled = loading;
  button.innerHTML = loading ? '<span class="btn-spinner"></span>Please wait...' : "Update Password";
}

document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get("token") || "";
  const button = byId("reset-submit");
  const loginButton = byId("login-submit");
  const passwordInput = byId("new-password");
  const confirmInput = byId("confirm-password");

  if (!token) {
    showMessage("auth-error", "Reset token is missing. Open the link from your email again.");
  }

  [passwordInput, confirmInput].forEach((input) => {
    if (!input) return;
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        button?.click();
      }
    });
  });

  button?.addEventListener("click", async () => {
    hideMessages();
    const password = passwordInput?.value || "";
    const confirm = confirmInput?.value || "";

    if (!token) {
      showMessage("auth-error", "Reset token is missing. Open the link from your email again.");
      return;
    }
    if (password.length < 6) {
      showMessage("auth-error", "Password must be at least 6 characters.");
      passwordInput?.focus();
      return;
    }
    if (password !== confirm) {
      showMessage("auth-error", "Passwords do not match.");
      confirmInput?.focus();
      return;
    }

    setLoading(button, true);
    try {
      const result = await SENTINEL_API.resetPassword(token, password);
      showMessage("auth-success", result?.message || "Password updated successfully. Sentinel AI accepted the new password. Please login again.");
      passwordInput.value = "";
      confirmInput.value = "";
      button.style.display = "none";
      if (loginButton) loginButton.style.display = "block";
    } catch (err) {
      showMessage("auth-error", err?.message || "Password reset failed. Please request a new link.");
    } finally {
      setLoading(button, false);
    }
  });

  loginButton?.addEventListener("click", () => {
    window.location.href = "login.html";
  });
});
