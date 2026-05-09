const state = {
  token: localStorage.getItem("dealroom.token") || "",
};

function setStatus(message) {
  document.getElementById("login-status").textContent = message;
}

function authHeaders() {
  return state.token ? { Authorization: `Bearer ${state.token}` } : {};
}

async function request(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...authHeaders(),
      ...(options.headers || {}),
    },
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.error || response.statusText);
  }
  return payload;
}

function renderDeals(deals) {
  const target = document.getElementById("deals");
  target.innerHTML = deals
    .map(
      (deal) => `
      <div class="deal">
        <strong>${deal.name}</strong>
        <span>${deal.account_name}</span>
        <span>${deal.stage} · $${Number(deal.value).toLocaleString()}</span>
        <span>Risk: ${deal.risk_severity}</span>
      </div>`,
    )
    .join("");
}

function renderNotifications(items) {
  const target = document.getElementById("notifications");
  target.innerHTML = items
    .map(
      (item) => `
      <div class="notification ${item.read ? "read" : "unread"}">
        <strong>${item.title}</strong>
        <p>${item.body}</p>
      </div>`,
    )
    .join("");
}

async function loadDashboard() {
  const [me, dashboard, deals, notifications] = await Promise.all([
    request("/api/me"),
    request("/api/dashboard"),
    request("/api/deals"),
    request("/api/notifications"),
  ]);
  document.getElementById("dashboard-shell").hidden = false;
  document.getElementById("me").textContent = JSON.stringify(me.user, null, 2);
  document.getElementById("pipeline").textContent = JSON.stringify(dashboard.dashboard.pipeline, null, 2);
  renderDeals(deals.deals);
  renderNotifications(notifications.notifications);
}

document.getElementById("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;
  setStatus("Signing in...");
  try {
    const result = await request("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    state.token = result.token;
    localStorage.setItem("dealroom.token", result.token);
    setStatus(`Signed in as ${result.user.username} (${result.user.role})`);
    await loadDashboard();
  } catch (error) {
    setStatus(`Login failed: ${error.message}`);
  }
});

if (state.token) {
  loadDashboard().catch(() => {});
}

