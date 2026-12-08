"use strict";

function csrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute("content") : "";
}

function setLastRefresh() {
  const el = document.getElementById("lastRefresh");
  if (!el) return;

  const now = new Date();

  const time = now.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false
  });

  const date = now.toLocaleDateString("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric"
  });

  el.textContent = `${time} • ${date}`;
}

function updateBlockingStatus(mode) {
  const el = document.getElementById("blockedStatus");
  if (!el) return;

  const value = String(mode || "").toLowerCase();

  el.classList.remove("ok", "bad");

  if (value === "monitoring") {
    el.textContent = "Monitoring";
    el.classList.add("bad");
  } else {
    el.textContent = "Enabled";
    el.classList.add("ok");
  }
}

async function loadSystemModeHeader() {
  const select = document.getElementById("modeSelect");
  if (!select) return;

  try {
    const res = await fetch("/system-mode");

    if (res.status === 401) {
      window.location.href = "/login";
      return;
    }

    if (!res.ok) {
      throw new Error("Failed to load system mode");
    }

    const data = await res.json();

    if (data.mode) {
      select.value = data.mode;
      select.dataset.currentMode = data.mode;
      updateBlockingStatus(data.mode);
    }
  } catch (err) {
    console.error("Error loading system mode:", err);
  }
}

async function updateSystemModeHeader(mode) {
  try {
    const res = await fetch("/system-mode", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken()
      },
      body: JSON.stringify({ mode })
    });

    if (res.status === 401) {
      window.location.href = "/login";
      return false;
    }

    const data = await res.json();

    if (!res.ok) {
      throw new Error(data.error || "Failed to update mode");
    }

    updateBlockingStatus(mode);
    setLastRefresh();
    return true;
  } catch (err) {
    console.error("Error updating system mode:", err);
    return false;
  }
}

function initModeSelectorHeader() {
  const select = document.getElementById("modeSelect");
  if (!select) return;

  select.addEventListener("change", async function () {
    const previousValue = select.dataset.currentMode || select.value;
    const newValue = select.value;

    const ok = await updateSystemModeHeader(newValue);

    if (ok) {
      select.dataset.currentMode = newValue;
    } else {
      select.value = previousValue;
    }
  });
}

function initSafeSearchButton() {
  const form = document.querySelector(".safesearch-form");
  const button = document.getElementById("safesearchToggleBtn");
  if (!form || !button) return;

  form.addEventListener("submit", () => {
    button.disabled = true;
    button.textContent = "Updating...";
  });
}

function fadeFlashMessages() {
  const messages = document.querySelectorAll(".flash-message");
  if (!messages.length) return;

  setTimeout(() => {
    messages.forEach((msg) => msg.classList.add("fade-out"));
  }, 10000);

  setTimeout(() => {
    messages.forEach((msg) => msg.remove());
  }, 10450);
}

document.addEventListener("DOMContentLoaded", () => {
  loadSystemModeHeader();
  initModeSelectorHeader();
  initSafeSearchButton();
  fadeFlashMessages();
  setLastRefresh();
});