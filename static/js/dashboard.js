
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

  const blockedE1 = document.getElementById("blockedToday");
  if (blockedE1) {
    blockedE1.textContent = data.blocked;
  }

  const mostBlockedE1 = document.getElementById("mostBlockedDomain");
  if (mostBlockedE1) {
    mostBlockedE1.textContent = "(loading...)";
  }
  setLastRefresh();
}

async function loadTopDomains() {
  const res = await fetch("/top-domains");
  const data = await res.json();

  const barsE1 = document.getElementById("topDomainsBars");
  if (!barsE1) return;

  if (!data.length) {
    barsE1.innerHTML = `<div class="muted">No domain data yet.</div>`;
    return;
  }

  //Clear existing content
  barsE1.innerHTML = "";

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

    barsE1.appendChild(row);
  });
}


loadStats();
loadTopDomains();

setInterval(() => {
  loadStats();
  loadTopDomains();
}, 10000);