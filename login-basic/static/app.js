(() => {
  "use strict";

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";

  const $ = (id) => document.getElementById(id);

  async function api(path, payload) {
    const res = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      credentials: "same-origin",
      body: JSON.stringify(payload || {}),
    });
    let data = {};
    try {
      data = await res.json();
    } catch {
      data = { ok: false, error: "Unexpected server response. Please try again." };
    }
    return { res, data };
  }

  function showMessage(el, text, type) {
    el.textContent = text;
    el.className = "message show " + type;
  }

  function showMessageWithLink(el, text, linkText, href, type) {
    el.textContent = "";
    const span = document.createElement("span");
    span.textContent = text + " ";
    const link = document.createElement("a");
    link.href = href;
    link.textContent = linkText;
    el.append(span, link);
    el.className = "message show " + type;
  }

  function clearMessage(el) {
    el.textContent = "";
    el.className = "message";
  }

  function setFieldError(input, message) {
    const error = document.getElementById(input.id + "-error");
    if (error) error.textContent = message;
    input.setAttribute("aria-invalid", message ? "true" : "false");
    input.classList.toggle("has-error", Boolean(message));
  }

  function setLoading(button, isLoading, loadingText, idleText) {
    button.disabled = isLoading;
    button.classList.toggle("is-loading", isLoading);
    const label = button.querySelector(".btn-label");
    if (label) label.textContent = isLoading ? loadingText : idleText;
  }

  function shake(el) {
    el.classList.remove("shake");
    void el.offsetWidth;
    el.classList.add("shake");
  }

  const emailRe = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  function validateEmail(input) {
    const value = input.value.trim();
    if (!value) {
      setFieldError(input, "Please enter your email address.");
      return false;
    }
    if (!emailRe.test(value)) {
      setFieldError(input, "Please enter a valid email address.");
      return false;
    }
    setFieldError(input, "");
    return true;
  }

  // ---------------------------------------------------------------------------
  // Password show/hide
  // ---------------------------------------------------------------------------
  function wirePasswordToggle(button, input) {
    if (!button || !input) return;
    button.addEventListener("click", () => {
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      button.setAttribute("aria-pressed", String(hidden));
      button.setAttribute("aria-label", hidden ? "Hide password" : "Show password");
      button.title = hidden ? "Hide password" : "Show password";
      input.focus({ preventScroll: true });
    });
  }

  wirePasswordToggle($("toggle-password"), $("password"));
  wirePasswordToggle($("toggle-signup-password"), $("signup-password"));

  // ---------------------------------------------------------------------------
  // Tabs (sign in / create account)
  // ---------------------------------------------------------------------------
  const tabs = Array.from(document.querySelectorAll(".tab"));

  function selectPanel(panelId, focusTab) {
    tabs.forEach((tab) => {
      const selected = tab.dataset.panel === panelId;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
      const panel = $(tab.dataset.panel);
      if (panel) panel.classList.toggle("hidden", !selected);
      if (selected && focusTab) tab.focus();
    });
    clearMessage($("global-message"));
  }

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => selectPanel(tab.dataset.panel, false));
  });

  document.querySelectorAll("[data-switch-panel]").forEach((btn) => {
    btn.addEventListener("click", () => selectPanel(btn.dataset.switchPanel, true));
  });

  // Arrow-key navigation between tabs
  document.querySelector(".tabs")?.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight"].includes(event.key)) return;
    event.preventDefault();
    const current = tabs.findIndex((t) => t.getAttribute("aria-selected") === "true");
    const next = (current + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
    selectPanel(tabs[next].dataset.panel, true);
  });

  // ---------------------------------------------------------------------------
  // Sign in
  // ---------------------------------------------------------------------------
  const loginForm = $("login-form");
  const usernameInput = $("username");
  const passwordInput = $("password");
  const rememberMe = $("remember-me");
  const saveLogin = $("save-login");
  const submitBtn = $("submit-btn");
  const globalMessage = $("global-message");
  const capsHint = $("caps-lock-hint");

  function validateUsername() {
    const value = usernameInput.value.trim();
    if (!value) {
      setFieldError(usernameInput, "Please enter your username or email.");
      return false;
    }
    if (value.length < 3) {
      setFieldError(usernameInput, "Must be at least 3 characters.");
      return false;
    }
    setFieldError(usernameInput, "");
    return true;
  }

  function validatePassword() {
    const value = passwordInput.value;
    if (!value) {
      setFieldError(passwordInput, "Please enter your password.");
      return false;
    }
    setFieldError(passwordInput, "");
    return true;
  }

  function handleCapsLock(event) {
    if (typeof event.getModifierState !== "function") return;
    capsHint.textContent = event.getModifierState("CapsLock") ? "Caps Lock is on." : "";
  }

  passwordInput.addEventListener("keyup", handleCapsLock);
  passwordInput.addEventListener("keydown", handleCapsLock);
  passwordInput.addEventListener("blur", () => {
    capsHint.textContent = "";
  });

  usernameInput.addEventListener("input", () => {
    if (usernameInput.getAttribute("aria-invalid") === "true") validateUsername();
  });
  passwordInput.addEventListener("input", () => {
    if (passwordInput.getAttribute("aria-invalid") === "true") validatePassword();
  });

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearMessage(globalMessage);

    const okUser = validateUsername();
    const okPass = validatePassword();
    if (!okUser || !okPass) {
      shake(document.querySelector(".card"));
      (okUser ? passwordInput : usernameInput).focus();
      return;
    }

    setLoading(submitBtn, true, "Signing in…", "Sign in");
    try {
      const { res, data } = await api("/api/login", {
        username: usernameInput.value.trim(),
        password: passwordInput.value,
        remember: rememberMe.checked,
        save_username: saveLogin.checked,
      });

      if (data.ok) {
        showMessage(globalMessage, data.message || "Signed in. Redirecting…", "success");
        setLoading(submitBtn, false, "Signing in…", "Signed in");
        submitBtn.disabled = true;
        window.location.assign(data.redirect || "/dashboard");
        return;
      }

      showMessage(globalMessage, data.error || "Unable to sign in. Please try again.", "error");
      if (res.status === 401) {
        passwordInput.focus();
        passwordInput.select();
      }
      shake(document.querySelector(".card"));
    } catch {
      showMessage(globalMessage, "Network error. Please check your connection and try again.", "error");
    } finally {
      if (!submitBtn.disabled) setLoading(submitBtn, false, "Signing in…", "Sign in");
    }
  });

  // ---------------------------------------------------------------------------
  // Sign up
  // ---------------------------------------------------------------------------
  const signupForm = $("signup-form");
  const signupUsername = $("signup-username");
  const signupEmail = $("signup-email");
  const signupPassword = $("signup-password");
  const signupBtn = $("signup-btn");
  const strengthFill = $("strength-fill");
  const strengthLabel = $("strength-label");

  function scorePassword(value) {
    let score = 0;
    if (value.length >= 8) score += 1;
    if (value.length >= 12) score += 1;
    if (/[a-z]/.test(value) && /[A-Z]/.test(value)) score += 1;
    if (/\d/.test(value)) score += 1;
    if (/[^A-Za-z0-9]/.test(value)) score += 1;
    return Math.min(score, 4);
  }

  function updateStrength() {
    const value = signupPassword.value;
    if (!value) {
      strengthFill.style.width = "0%";
      strengthLabel.textContent = "Use 8+ characters with upper, lower and a number.";
      return;
    }
    const score = scorePassword(value);
    const widths = ["15%", "35%", "60%", "80%", "100%"];
    const colors = ["#b84a3c", "#c9822f", "#b5a12a", "#4a8f6b", "#1f7a57"];
    const labels = ["Very weak", "Weak", "Fair", "Good", "Strong"];
    strengthFill.style.width = widths[score];
    strengthFill.style.background = colors[score];
    strengthLabel.textContent = labels[score];
  }

  signupPassword.addEventListener("input", updateStrength);

  function validateSignup() {
    let ok = true;

    const username = signupUsername.value.trim();
    if (username.length < 3 || username.length > 30) {
      setFieldError(signupUsername, "Username must be 3–30 characters.");
      ok = false;
    } else if (!/^[A-Za-z0-9._-]+$/.test(username)) {
      setFieldError(signupUsername, "Use only letters, numbers, dot, underscore or hyphen.");
      ok = false;
    } else {
      setFieldError(signupUsername, "");
    }

    if (!validateEmail(signupEmail)) ok = false;

    const pw = signupPassword.value;
    let pwError = "";
    if (pw.length < 8) pwError = "Password must be at least 8 characters.";
    else if (!/[a-z]/.test(pw)) pwError = "Password must include a lowercase letter.";
    else if (!/[A-Z]/.test(pw)) pwError = "Password must include an uppercase letter.";
    else if (!/\d/.test(pw)) pwError = "Password must include a number.";
    setFieldError(signupPassword, pwError);
    if (pwError) ok = false;

    return ok;
  }

  signupForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearMessage(globalMessage);

    if (!validateSignup()) {
      shake(document.querySelector(".card"));
      return;
    }

    setLoading(signupBtn, true, "Creating account…", "Create account");
    try {
      const { data } = await api("/api/register", {
        username: signupUsername.value.trim(),
        email: signupEmail.value.trim(),
        password: signupPassword.value,
      });

      if (data.ok) {
        showMessage(
          globalMessage,
          data.message || "Account created. You can sign in now.",
          "success"
        );
        // Prefill sign-in with the new account.
        usernameInput.value = signupUsername.value.trim();
        signupForm.reset();
        updateStrength();
        selectPanel("panel-signin", false);
        showMessage(
          globalMessage,
          data.message || "Account created. You can sign in now.",
          "success"
        );
        passwordInput.focus();
      } else {
        showMessage(globalMessage, data.error || "Could not create the account.", "error");
      }
    } catch {
      showMessage(globalMessage, "Network error. Please try again.", "error");
    } finally {
      setLoading(signupBtn, false, "Creating account…", "Create account");
    }
  });

  // ---------------------------------------------------------------------------
  // Forgot password modal
  // ---------------------------------------------------------------------------
  const forgotBtn = $("forgot-password-btn");
  const modal = $("forgot-modal");
  const modalBackdrop = $("modal-backdrop");
  const closeModalBtn = $("close-modal");
  const cancelReset = $("cancel-reset");
  const resetForm = $("reset-form");
  const resetEmail = $("reset-email");
  const resetSubmitBtn = $("reset-submit-btn");
  const resetMessage = $("reset-message");

  let lastFocus = null;

  function openModal() {
    lastFocus = document.activeElement;
    resetForm.reset();
    clearMessage(resetMessage);
    setFieldError(resetEmail, "");
    modal.classList.add("open");
    modal.setAttribute("aria-hidden", "false");
    document.body.style.overflow = "hidden";

    const maybeEmail = usernameInput.value.trim();
    if (emailRe.test(maybeEmail)) resetEmail.value = maybeEmail;

    requestAnimationFrame(() => resetEmail.focus());
  }

  function closeModal() {
    modal.classList.remove("open");
    modal.setAttribute("aria-hidden", "true");
    document.body.style.overflow = "";
    clearMessage(resetMessage);
    setFieldError(resetEmail, "");
    setLoading(resetSubmitBtn, false, "Sending…", "Send reset link");
    if (lastFocus && typeof lastFocus.focus === "function") lastFocus.focus();
  }

  forgotBtn.addEventListener("click", openModal);
  closeModalBtn.addEventListener("click", closeModal);
  cancelReset.addEventListener("click", closeModal);
  modalBackdrop.addEventListener("click", closeModal);

  resetEmail.addEventListener("input", () => {
    if (resetEmail.getAttribute("aria-invalid") === "true") validateEmail(resetEmail);
  });

  resetForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearMessage(resetMessage);
    if (!validateEmail(resetEmail)) {
      resetEmail.focus();
      return;
    }

    setLoading(resetSubmitBtn, true, "Sending…", "Send reset link");
    try {
      const { data } = await api("/api/forgot-password", { email: resetEmail.value.trim() });
      if (data.ok) {
        if (data.dev_reset_link) {
          // Local development convenience: no email provider configured.
          showMessageWithLink(
            resetMessage,
            data.message || "Reset link created.",
            "Open reset link",
            data.dev_reset_link,
            "success"
          );
        } else {
          showMessage(resetMessage, data.message || "Check your inbox for the reset link.", "success");
        }
        resetForm.reset();
      } else {
        showMessage(resetMessage, data.error || "Could not create a reset link.", "error");
      }
    } catch {
      showMessage(resetMessage, "Network error. Please try again.", "error");
    } finally {
      setLoading(resetSubmitBtn, false, "Sending…", "Send reset link");
    }
  });

  // Escape + focus trap for the modal
  document.addEventListener("keydown", (event) => {
    if (!modal.classList.contains("open")) return;

    if (event.key === "Escape") {
      closeModal();
      return;
    }

    if (event.key === "Tab") {
      const focusable = Array.from(
        modal.querySelectorAll('button, [href], input, [tabindex]:not([tabindex="-1"])')
      ).filter((el) => !el.disabled && el.offsetParent !== null);
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  });

  // ---------------------------------------------------------------------------
  // Init
  // ---------------------------------------------------------------------------
  if (usernameInput.value.trim()) {
    passwordInput.focus();
  } else {
    usernameInput.focus();
  }

  // Clearing the box removes the remembered username before submitting.
  saveLogin.addEventListener("change", () => {
    if (!saveLogin.checked) {
      document.cookie = "saved_username=; Max-Age=0; path=/; SameSite=Lax";
    }
  });
})();