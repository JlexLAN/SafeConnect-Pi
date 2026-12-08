
"use strict";

function csrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute("content") : "";
}
// SafeConnect-Pi 

function setLastRefresh() {
  const el = document.getElementById("lastRefresh");
  if (!el) return;
  
  const now = new Date();

  const time = now.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });

  const date = now.toLocaleDateString("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric"
  });

  el.textContent = `${time} • ${date}`;
}

async function fetchWithAuth(url) {
  const res = await fetch(url);

  if (res.status === 401) {
    window.location.href = "/login";
    throw new Error("Session expired");
  }

  return res;
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function setDnsStatus(ok, msg) {
  const el = document.getElementById("dnsStatus");
  if (!el) return;

  el.textContent = msg || (ok ? "OK" : "API DOWN");
  el.classList.remove("ok", "bad");
  el.classList.add(ok ? "ok" : "bad");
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

async function loadSystemMode() {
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

async function updateSystemMode(mode) {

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

    return true;
  } catch (err) {
    console.error("Error updating system mode:", err);
    return false;
  }
}

function initModeSelector() {
  const select = document.getElementById("modeSelect");

  if (!select) return;

  select.addEventListener("change", async function () {
    const previousValue = select.dataset.currentMode || select.value;
    const newValue = select.value;

    const ok = await updateSystemMode(newValue);

    if (ok) {
      select.dataset.currentMode = newValue;
    } else {
      select.value = previousValue;
    }
  });
}

// Track whether the last refresh cycle had any failures
let lastCycleHadFailure = false;

function markFailure() {
  lastCycleHadFailure = true;
}

async function loadDevices() {
  const tbody = document.getElementById("devicesTableBody");
  if (!tbody) return;

  try {
    const res = await fetchWithAuth("/devices");
    const data = await res.json();
    const devices = Array.isArray(data.devices) ? data.devices : [];

    if (devices.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="3">No active devices in the last 15 minutes.</td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = devices.map((device) => `
      <tr>
        <td>${escapeHtml(device.client_ip || "--")}</td>
        <td>${escapeHtml(device.hostname || "--")}</td>
        <td>${escapeHtml(`Active • ${device.blocked_queries ?? 0} blocked`)}</td>
      </tr>
    `).join("");
  } catch (err) {
    console.error("Failed to load devices:", err);
    tbody.innerHTML = `
      <tr>
        <td colspan="3">Unable to load device data.</td>
      </tr>
    `;
  }
}

async function loadNotices() {
  const list = document.getElementById("systemNoticesList");
  if (!list) return;

  try {
    const res = await fetchWithAuth("/notices");
    const data = await res.json();

    const systemStatus = data.system_status || "--";
    const lastUpdate = data.last_update || "--";
    const protectionLists = data.protection_lists || "--";

    let protectionListsHtml = escapeHtml(protectionLists);

    if (protectionLists.includes("|")) {
      const parts = protectionLists.split("|");

      if (parts.length === 2) {
        const enabledPart = escapeHtml(parts[0].trim());
        const domainsPartRaw = parts[1].trim();

        const match = domainsPartRaw.match(/^([\d,]+)\s+(.*)$/);

        if (match) {
          const numberPart = escapeHtml(match[1]);
          const textPart = escapeHtml(match[2]);

          protectionListsHtml = `${enabledPart} | <span class="domains-number">${numberPart}</span> ${textPart}`;
        } else {
          protectionListsHtml = `${enabledPart} | ${escapeHtml(domainsPartRaw)}`;
        }
      }
    }

    list.innerHTML = `
      <li><span class="label">System Status</span><span class="value">${escapeHtml(systemStatus)}</span></li>
      <li><span class="label">Last Activity Update</span><span class="value">${escapeHtml(lastUpdate)}</span></li>
      <li><span class="label">Protection Lists</span><span class="value">${protectionListsHtml}</span></li>
    `;
  } catch (err) {
    console.error("Failed to load notices:", err);
    list.innerHTML = `
      <li>Unable to load system notices.</li>
    `;
  }
}

async function loadStats() {
  try {
    const res = await fetchWithAuth("/stats");
    if (!res.ok) throw new Error(`/stats HTTP ${res.status}`);
    const data = await res.json();

    const blockedEl = document.getElementById("blockedToday");
    if (blockedEl) blockedEl.textContent = data.blocked;
    
    const topBlockedEl = document.getElementById("topBlockedDomains");
    if (topBlockedEl) {
      const items = Array.isArray(data.top_blocked_domains) ? data.top_blocked_domains : [];

      if (!items.length) {
        topBlockedEl.textContent = "--";
      } else {
        topBlockedEl.innerHTML = items.map(item =>
          `<div>${escapeHtml(item.domain)} <span class="muted">(${item.hits})</span></div>`
        ).join("");
      }
    }
    
  } catch (err) {
    markFailure();

    const blockedEl = document.getElementById("blockedToday");
    if (blockedEl) blockedEl.textContent = "--";

    const topBlockedEl = document.getElementById("topBlockedDomains");
    if (topBlockedEl) topBlockedEl.textContent = "--";
  }
}

async function loadTopDomains() {
  try {
    const res = await fetchWithAuth("/top-domains");
    if (!res.ok) throw new Error(`/top-domains HTTP ${res.status}`);
    const data = await res.json();

    const barsEl = document.getElementById("topDomainsBars");
    if (!barsEl) return;

    if (!data.length) {
      barsEl.innerHTML = `<div class="muted">No domain data yet.</div>`;
      return;
    }
    barsEl.innerHTML = "";

    // Find the highest hit count for proportional scaling
    const maxHits = Math.max(...data.map(item => item.hits), 1);

    data.forEach((item, index) => {
      const percentage = Math.round((item.hits / maxHits) * 100);

      const row = document.createElement("div");
      row.className = "bar-row" + (index === 0 ? " top-domain" : "");

      row.innerHTML = `
        <div class="bar-label" title="${escapeHtml(item.domain)}">${escapeHtml(item.domain)}</div>
        <div class="bar">
          <div class="bar-fill" style="width:${percentage}%"></div>
        </div>
        <div class="bar-count">${item.hits}</div>
      `;

      barsEl.appendChild(row);
    });
  } catch (err) {
    markFailure();
    const barsEl = document.getElementById("topDomainsBars");
    if (barsEl) barsEl.innerHTML = `<div class="muted">API unavailable</div>`;
  }
}

async function resetDnsActivity() {
  const confirmed = confirm(
    "Reset the DNS Activity Overview chart from this point onward?"
  );

  if (!confirmed) return;

  try {
    const res = await fetch("/admin/reset-dns-overview", {
      method: "POST",
      headers: { "X-CSRF-Token": csrfToken() }
    });

    const data = await res.json();

    if (!res.ok) {
      throw new Error(data.message || "Reset failed");
    }

    alert("DNS Activity Overview chart reset successfully.");

    refreshAll();

  } catch (err) {
    alert("Failed to reset DNS activity.");
    console.error(err);
  }
}

function getCategoryBadgeClass(category) {
  const value = String(category || "").toLowerCase().trim();

  if (value === "adult") return "badge badge-adult";
  if (value === "malware" || value === "threat") return "badge badge-threat";
  if (value === "phishing") return "badge badge-phishing";
  if (value === "social media") return "badge badge-social";
  if (value === "ads/tracking") return "badge badge-ads";
  if (value === "gambling") return "badge badge-gambling";
  if (value === "piracy") return "badge badge-piracy";
  if (value === "url shortener") return "badge badge-url";
  if (value === "abused tld") return "badge badge-tld";
  if (value === "scam") return "badge badge-scam";
  return "badge badge-policy";
}

function renderBlockedTableAndSummary(recentEvents) {
  const tbody = document.getElementById("blockedRecentBody");
  const mostBlockedEl = document.getElementById("mostBlockedDomain");
  
  if (!tbody) return;

  const blockedRaw = (recentEvents || [])
    .filter(ev => String(ev.action || "").toLowerCase() === "blocked");

  const seenDomains = new Set();
  const blocked = [];

  for (const ev of blockedRaw) {
    const domainKey = String(ev.domain || "").toLowerCase().trim();
    if (!domainKey || seenDomains.has(domainKey)) continue;

    seenDomains.add(domainKey);
    blocked.push(ev);

    if (blocked.length >= 100) break;
  }

  tbody.innerHTML = "";

  if (blocked.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td class="muted">--</td>
        <td class="muted">--</td>
        <td class="muted">--</td>
        <td class="muted">--</td>
      </tr>
    `;

    if (mostBlockedEl) mostBlockedEl.textContent = "--";
    return;
  }


  //const counts = new Map();

  blocked.forEach(ev => {
    const domainRaw = ev.domain || "--";
    const ipRaw = ev.client_ip || "--";

    // Phase 9: backend-driven category + reason
    const categoryRaw = (ev.block_category ?? "").trim() || "Policy";
    const reasonRaw = (ev.block_reason ?? "").trim() || "Blocked by policy";

    const domain = escapeHtml(domainRaw);
    const ip = escapeHtml(ipRaw);
    const category = escapeHtml(
      categoryRaw.charAt(0).toUpperCase() + categoryRaw.slice(1));
    const reason = escapeHtml(reasonRaw);
    const badgeClass = getCategoryBadgeClass(categoryRaw);

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="domain-cell" title="${domain}">${domain}</td>
      <td>${ip}</td>
      <td><span class="${badgeClass}">${category}</span></td>
      <td class="reason-cell">
        <span class="info-badge">
          i
          <span class="tooltip-box">${reason}</span>
        </span>
      </td>
    `;
    tbody.appendChild(tr);

    //counts.set(domainRaw, (counts.get(domainRaw) || 0) + 1);
  });


  // Most blocked domain (within displayed blocked set)
//   if (mostBlockedEl) {
//     let bestDomain = "--";
//     let bestCount = -1;

//     for (const [d, c] of counts.entries()) {
//       if (c > bestCount) {
//         bestDomain = d;
//         bestCount = c;
//       }
//     }
//     mostBlockedEl.textContent = bestDomain;
//   }
 }

async function loadRecent() {
  try {
    const res = await fetchWithAuth("/recent");
    if (!res.ok) throw new Error(`/recent HTTP ${res.status}`);
    const data = await res.json();

    const tbody = document.getElementById("recentQueriesBody");
    if (!tbody) return;

    tbody.innerHTML = "";

    if (!data.length) {
      tbody.innerHTML = `
        <tr>
          <td class="muted">--</td>
          <td class="muted">--</td>
          <td class="muted">No recent DNS events</td>
          <td class="muted">--</td>
        </tr>
      `;
      // renderBlockedTableAndSummary([]);
      return;
    }

    // Show most recent first (already sorted by backend)
    data.slice(0, 100).forEach(ev => {
      const tr = document.createElement("tr");

      const timestamp = escapeHtml(ev.timestamp ?? "--");
      const ip = escapeHtml(ev.client_ip ?? "--");
      const domainRaw = (ev.domain ?? "--");
      const domain = escapeHtml(domainRaw);
      const actionRaw = String(ev.action ?? "--").toUpperCase();
      const action = escapeHtml(actionRaw);

      const actionClass = actionRaw === "BLOCKED" ? "blocked"
                        : actionRaw === "ALLOWED" ? "allowed"
                        :actionRaw === "WOULD_BLOCK" ? "would-block"
                        : "";
      if (actionRaw === "BLOCKED") {
        tr.classList.add("blocked-row");
      } else if (actionRaw === "WOULD_BLOCK") {
        tr.classList.add("would-block-row");
      }
      
      tr.innerHTML = `
        <td>${timestamp}</td>
        <td>${ip}</td>
        <td title="${domain}" class="domain-cell">${domain}</td>
        <td class="${actionClass}">
          ${
            actionRaw === "WOULD_BLOCK"
              ? `<span class="action-tooltip-trigger">
                  ${action}
                  <span class="tooltip-box">This request would be blocked if Filtering mode was active.</span>
                </span>`
              : action
          }
        </td>
      `;


      tbody.appendChild(tr);
    });

    // renderBlockedTableAndSummary(data);

  } catch (err) {
    markFailure();

    const tbody = document.getElementById("recentQueriesBody");
    if (tbody) {
      tbody.innerHTML = `
        <tr>
          <td class="muted">API unavailable</td>
          <td class="muted">--</td>
          <td class="muted">--</td>
          <td class="muted">--</td>
        </tr>
      `;
    }

    // renderBlockedTableAndSummary([]);
  }
}

async function loadRecentBlocked() {
  try {
    const res = await fetchWithAuth("/recent-blocked");
    if (!res.ok) throw new Error(`/recent-blocked HTTP ${res.status}`);
    const data = await res.json();

    renderBlockedTableAndSummary(data);

  } catch (err) {
    markFailure();
    renderBlockedTableAndSummary([]);
  }
}

async function refreshAll() {
  lastCycleHadFailure = false;

  await Promise.all([
    loadStats(),
    loadDevices(),
    loadNotices(),
    loadTopDomains(),
    loadRecent(),
    loadRecentBlocked(),
  ]);

  // Update status and timestamp once per cycle

  setDnsStatus(!lastCycleHadFailure);
  setLastRefresh();
}

// Initial load + interval
document.addEventListener("DOMContentLoaded", () => {
  const resetBtn = document.getElementById("resetDnsActivityBtn");

  if (resetBtn) {
    resetBtn.addEventListener("click", resetDnsActivity);
  }
  initModeSelector();
  loadSystemMode();
  refreshAll();
  setInterval(refreshAll, 10000);
});
