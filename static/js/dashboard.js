
// SafeConnect-Pi — Phase 8: Live dashboard wiring (read-only)
// Renders into existing Phase 7 HTML IDs.

function setLastRefresh() {
  const el = document.getElementById("lastRefresh");
  if (!el) return;
  
  const now = new Date();

  el.textContent = now.toLocaleDateString("en-GB", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });
}

async function loadStats() {
  const res = await fetch("/stats");
  const data = await res.json();

  const blockedEl = document.getElementById("blockedToday");
  if (blockedEl) {
    blockedEl.textContent = data.blocked;
  }

  const mostBlockedEl = document.getElementById("mostBlockedDomain");
  if (mostBlockedEl) {
    mostBlockedEl.textContent = "(loading...)";
  }
  setLastRefresh();
}

async function loadTopDomains() {
  const res = await fetch("/top-domains");
  const data = await res.json();

  const barsEl = document.getElementById("topDomainsBars");
  if (!barsEl) return;

  if (!data.length) {
    barsEl.innerHTML = `<div class="muted">No domain data yet.</div>`;
    return;
  }

  //Clear existing content
  barsEl.innerHTML = "";

  //Find the highest hit count for proportional scaling
  const maxHits = Math.max(...data.map(item => item.hits));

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
}

async function loadRecent() {
  const res = await fetch("/recent");
  const data = await res.json();

  const preEl = document.getElementById("recentQueriesText");
  if (!preEl) return;

  if (!data.length) {
    preEl.textContent = "No recent DNS events.";
    return;
    }

  const W_TS = 19;   // "YYYY-MM-DD HH:MM:SS"
  const W_IP = 13;   // fits 192.168.0.100
  const W_DOMAIN = 28;
  const W_ACTION = 7;

  const header =
  `${"Timestamp".padEnd(W_TS)} ` +  
  `${"Client IP".padEnd(W_IP)} ` + 
  `${"Domain".padEnd(W_DOMAIN)} ` + 
  `${"Action".padEnd(W_ACTION)}\n` +
  `${"-".repeat(W_TS)} ` +  
  `${"-".repeat(W_IP)} ` + 
  `${"-".repeat(W_DOMAIN)} ` + 
  `${"-".repeat(W_ACTION)}`;

  const lines = data.map(ev => {
    const ts = String(ev.timestamp ?? "").padEnd(W_TS, " ");
    const ip = String(ev.client_ip ?? "").padEnd(W_IP, " ");
    const d = String(ev.domain ?? "");
    const domain = (d.length > W_DOMAIN ? d.slice(0, W_DOMAIN - 1) + "…" : d).padEnd(W_DOMAIN, " ");
    const action = String(ev.action ?? "").toUpperCase().padEnd(W_ACTION, " ");

    return `${ts} ${ip} ${domain} ${action}`;
  });
  preEl.textContent = `${header}\n${lines.join("\n")}`;
  renderBlockedTableAndSummary(data);
}

function renderBlockedTableAndSummary(recentEvents) {
  const tbody = document.getElementById("blockedRecentBody");
  const mostBlockedEl = document.getElementById("mostBlockedDomain");

  if (!tbody) return;

  // Filter blocked
  const blocked = recentEvents.filter(ev => String(ev.action).toLowerCase() === "blocked");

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

    // Table row + Basic policy-based reason (full version of reason not implemented yet)
    const reasonLabel = "Blocked by policy";
    const reasonTooltip = "This domain was blocked by SafeConnect-Pi DNS filtering rules to protect users from unsafe or restricted content.";

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${domain}</td>
      <td>${ip}</td>
      <td>Policy</td>
      <td title="${reasonTooltip}" style="cursor: help;">
        ${reasonLabel}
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

// Initial load 
loadStats();
loadTopDomains();
loadRecent();


// Auto refresh
setInterval(() => {
  loadStats();
  loadTopDomains();
  loadRecent();
}, 10000);