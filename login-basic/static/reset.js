(() => {
  "use strict";

  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const $ = (id) => document.getElementById(id);

  const form = $("new-password-form");
  const token = form?.dataset.token || "";
  const password = $("reset-password");
  const confirm = $("reset-password-confirm");
  const submitBtn = $("new-password-btn");
  const message = $("reset-page-message");
  const strengthFill = $("strength-fill");
  const strengthLabel = $("strength-label");

  function setFieldError(input, text) {
    const error = document.getElementById(input.id + "-error");
    if (error) error.textContent = text;
    input.setAttribute("aria-invalid", text ? "true" : "false");
    input.classList.toggle("has-error", Boolean(text));
  }

  function showMessage(text, type) {
    message.textContent = text;
    message.className = "message show " + type;
  }

  function setLoading(isLoading) {
    submitBtn.disabled = isLoading;
    submitBtn.classList.toggle("is-loading", isLoading);
    const label = submitBtn.querySelector(".btn-label");
    if (label) label.textContent = isLoading ? "Updating…" : "Update password";
  }

  function wireToggle(button, input) {
    if (!button || !input) return;
    button.addEventListener("click", () => {
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      button.setAttribute("aria-pressed", String(hidden));
      button.setAttribute("aria-label", hidden ? "Hide password" : "Show password");
      input.focus({ preventScroll: true });
    });
  }

  wireToggle($("toggle-reset-password"), password);
  wireToggle($("toggle-reset-password-confirm"), confirm);

  function score(value) {
    let s = 0;
    if (value.length >= 8) s += 1;
    if (value.length >= 12) s += 1;
    if (/[a-z]/.test(value) && /[A-Z]/.test(value)) s += 1;
    if (/\d/.test(value)) s += 1;
    if (/[^A-Za-z0-9]/.test(value)) s += 1;
    return Math.min(s, 4);
  }

  password.addEventListener("input", () => {
    const value = password.value;
    if (!value) {
      strengthFill.style.width = "0%";
      strengthLabel.textContent = "Use 8+ characters with upper, lower and a number.";
      return;
    }
    const labels = ["Very weak", "Weak", "Fair", "Good", "Strong"];
    const widths = ["15%", "35%", "60%", "80%", "100%"];
    const colors = ["#b84a3c", "#c9822f", "#b5a12a", "#4a8f6b", "#1f7a57"];
    const s = score(value);
    strengthFill.style.width = widths[s];
    strengthFill.style.background = colors[s];
    strengthLabel.textContent = labels[s];
  });

  function validate() {
    let ok = true;
    const pw = password.value;

    let pwError = "";
    if (pw.length < 8) pwError = "Password must be at least 8 characters.";
    else if (!/[a-z]/.test(pw)) pwError = "Password must include a lowercase letter.";
    else if (!/[A-Z]/.test(pw)) pwError = "Password must include an uppercase letter.";
    else if (!/\d/.test(pw)) pwError = "Password must include a number.";
    setFieldError(password, pwError);
    if (pwError) ok = false;

    if (confirm.value !== pw) {
      setFieldError(confirm, "Passwords do not match.");
      ok = false;
    } else {
      setFieldError(confirm, "");
    }

    return ok;
  }

  confirm.addEventListener("input", () => {
    if (confirm.value && confirm.value !== password.value) {
      setFieldError(confirm, "Passwords do not match.");
    } else if (confirm.value) {
      setFieldError(confirm, "");
    }
  });

  password.addEventListener("input", () => {
    if (password.getAttribute("aria-invalid") === "true") {
      // Re-run password checks once the user starts fixing it.
      const pw = password.value;
      if (pw.length >= 8 && /[a-z]/.test(pw) && /[A-Z]/.test(pw) && /\d/.test(pw)) {
        setFieldError(password, "");
      }
    }
    if (confirm.value) {
      setFieldError(confirm, confirm.value === password.value ? "" : "Passwords do not match.");
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    message.className = "message";

    if (!validate()) return;

    setLoading(true);
    try {
      const res = await fetch("/api/reset-password", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "same-origin",
        body: JSON.stringify({ token, password: password.value }),
      });
      const data = await res.json();

      if (data.ok) {
        showMessage(data.message || "Password updated. Redirecting to sign in…", "success");
        setLoading(false);
        submitBtn.disabled = true;
        form.querySelectorAll("input, button").forEach((el) => (el.disabled = true));
        setTimeout(() => window.location.assign(data.redirect || "/"), 1200);
        return;
      }

      showMessage(data.error || "Could not update the password.", "error");
      setLoading(false);
    } catch {
      showMessage("Network error. Please try again.", "error");
      setLoading(false);
    }
  });

  password.focus();
})();