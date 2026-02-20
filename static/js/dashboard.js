function setLastRefresh() {
  const el = document.getElementById("lastRefresh");
  if (!el) return;
  el.textContent = new Date().toLocaleString();
}

setLastRefresh();
setInterval(setLastRefresh, 15000);