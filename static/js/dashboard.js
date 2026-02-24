
// SafeConnect-Pi — Phase 8: Live dashboard wiring (read-only)
// Renders into existing Phase 7 HTML IDs.

function setLastRefresh() {
  const el = document.getElementById("lastRefresh");
  if (!el) return;
  
  const now = new Date();

  el.textContent = now.toLocaleString("en-GB", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
}

function setDnsStatus(ok, msg) {
  const el = document.getElementById("dnsStatus");
  if (!el) return;

  el.textContent = msg || (ok ? "OK" : "API DOWN");
  el.classList.remove("ok", "bad");
  el.classList.add(ok ? "ok" : "bad");
}

// Track whether the last refresh cycle had any failures
let lastCycleHadFailure = false;

function markFailure() {
  lastCycleHadFailure = true;
}

async function loadStats() {
  try {
    const res = await fetch("/stats");
    if (!res.ok) throw new Error(`/stats HTTP ${res.status}`);
    const data = await res.json();

    const blockedEl = document.getElementById("blockedToday");
    if (blockedEl) blockedEl.textContent = data.blocked;
    
    const mostBlockedEl = document.getElementById("mostBlockedDomain");
    if (mostBlockedEl && mostBlockedEl.textContent === "(loading...)") {
      mostBlockedEl.textContent = "--";
    }
  } catch (err) {
    markFailure();
    const blockedEl = document.getElementById("blockedToday");
    if (blockedEl) blockedEl.textContent = "--";
  }
}

async function loadTopDomains() {
  try {
    const res = await fetch("/top-domains");
    if (!res.ok) throw new Error(`/top-domains HTTP ${res.status}`);
    const data = await res.json();

    const barsEl = document.getElementById("topDomainsBars");
    if (!barsEl) return;

    if (!data.length) {
      barsEl.innerHTML = `<div class="muted">No domain data yet.</div>`;
      return;
    }
    barsEl.innerHTML = "";

    //Find the highest hit count for proportional scaling
    const maxHits = Math.max(...data.map(item => item.hits), 1);

    data.forEach(item => {
      const percentage = Math.round((item.hits / maxHits) * 100);

      const row = document.createElement("div");
      row.className = "bar-row";

      row.innerHTML = `
        <div class="bar-label">${item.domain}</div>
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

async function loadRecent() {
  try {
    const res = await fetch("/recent");
    if (!res.ok) throw new Error(`/recent HTTP ${res.status}`);
    const data = await res.json();

    const preEl = document.getElementById("recentQueriesText");
    if (!preEl) return;

    if (!data.length) {
      preEl.textContent = "No recent DNS events.";
      renderBlockedTableAndSummary([]); // clears table + summary cleanly
      return;
    }


    // --- fixed-width header/rows here ---
    const W_TS = 19;   // "YYYY-MM-DD HH:MM:SS"
    const W_IP = 13;   // fits 192.168.0.100
    const W_DOMAIN = 28;
    const W_ACTION = 7;

    const header =
      `${"Timestamp".padEnd(W_TS)}  ` +  
      `${"Client IP".padEnd(W_IP)}  ` + 
      `${"Domain".padEnd(W_DOMAIN)}  ` + 
      `${"Action".padEnd(W_ACTION)}\n` +
      `${"-".repeat(W_TS)}  ` +  
      `${"-".repeat(W_IP)}  ` + 
      `${"-".repeat(W_DOMAIN)}  ` + 
      `${"-".repeat(W_ACTION)}`;

    const lines = data.map(ev => {
      const ts = String(ev.timestamp ?? "").padEnd(W_TS, " ");
      const ip = String(ev.client_ip ?? "").padEnd(W_IP, " ");
      const d = String(ev.domain ?? "");
      const domain = (d.length > W_DOMAIN ? d.slice(0, W_DOMAIN - 1) + "…" : d).padEnd(W_DOMAIN, " ");
      const action = String(ev.action ?? "").toUpperCase().padEnd(W_ACTION, " ");

      return `${ts}  ${ip}  ${domain}  ${action}`;
    });

    preEl.textContent = `${header}\n${lines.join("\n")}`;
    renderBlockedTableAndSummary(data);
  } catch (err) {
    markFailure();
    const preEl = document.getElementById("recentQueriesText");
    if (preEl) preEl.textContent = "API unavailable";

    renderBlockedTableAndSummary([]); // clears blocked table + summary
  }
}

function renderBlockedTableAndSummary(recentEvents) {
  const tbody = document.getElementById("blockedRecentBody");
  const mostBlockedEl = document.getElementById("mostBlockedDomain");

  if (!tbody) return;

  // Filter blocked
  const blocked = recentEvents
    .filter(ev => String(ev.action).toLowerCase() === "blocked")
    .slice(0, 10); // cap to 10 rows


  // Clear existing placeholder rows
  tbody.innerHTML = "";

  // Populate table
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

  // Count domains for "most blocked"
  const counts = new Map();

  blocked.forEach(ev => {
    const domain = ev.domain || "--";
    const ip = ev.client_ip || "--";

    // Phase 9: backend-driven category + reason
    const category = (ev.block_category ?? "").trim() || "Policy";
    const reason = (ev.block_reason ?? "").trim() || "Blocked by Policy";

    
    const safeDomain = escapeHtml(domain);
    const safeIp = escapeHtml(ip);
    const safeCategory = escapeHtml(category);
    const safeReason = escapeHtml(reason);

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td title="${safeDomain}">${safeDomain}</td>
      <td>${safeIp}</td>
      <td>${safeCategory}</td>
      <td class="reason-cell">
      <span class="info-badge" title="${safeReason}">i</span>
      </td>
    `;
    tbody.appendChild(tr);

    // Count domain hits
    counts.set(domain, (counts.get(domain) || 0) + 1);
  });

  // Compute "most blocked domain"
  if(mostBlockedEl) {
    let bestDomain = "--";
    let bestCount = -1;

    for (const [d, c] of counts.entries()) {
      if (c > bestCount) {
        bestDomain = d;
        bestCount = c;
      }
    }
    mostBlockedEl.textContent = bestDomain;
  }
}

async function refreshAll() {
  lastCycleHadFailure = false;

  await Promise.all([
    loadStats(),
    loadTopDomains(),
    loadRecent(),
  ]);

  // Update status and timestamp once per cycle

  setDnsStatus(!lastCycleHadFailure);
  setLastRefresh();
}

// Initial load + interval
refreshAll();
setInterval(refreshAll, 10000);
