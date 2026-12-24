let appState = null;
let selectedEmailId = "email-001";
let currentMode = "after";
let activeConfirmationId = null;

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = String(text ?? "");
  return div.innerHTML;
}

function showError(message) {
  const el = document.getElementById("errorBanner");
  if (!message) {
    el.classList.add("hidden");
    el.textContent = "";
    return;
  }
  el.textContent = message;
  el.classList.remove("hidden");
}

function renderInbox() {
  if (!appState) return;
  const list = document.getElementById("emailList");
  list.innerHTML = appState.emails
    .map((email) => {
      const riskClass = `risk-${email.scan.risk_level.toLowerCase()}`;
      const active = email.id === selectedEmailId ? "active" : "";
      return `
        <button class="email-item ${active}" data-email="${escapeHtml(email.id)}">
          <div><strong>${escapeHtml(email.subject)}</strong></div>
          <div class="email-meta">${escapeHtml(email.sender)} · <span class="${riskClass}">${escapeHtml(email.scan.risk_level)}</span></div>
        </button>`;
    })
    .join("");

  list.querySelectorAll(".email-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      selectedEmailId = btn.dataset.email;
      renderInbox();
    });
  });

  const selected = appState.emails.find((e) => e.id === selectedEmailId) || appState.emails[0];
  if (selected) {
    document.getElementById("emailDetail").innerHTML = `
      <h3>${escapeHtml(selected.subject)}</h3>
      <div class="muted">${escapeHtml(selected.sender)} · ${escapeHtml(selected.timestamp)}</div>
      <div class="output-box">${escapeHtml(selected.body)}</div>
      <div class="muted" style="margin-top:10px">
        Scan Risk: <span class="risk-${selected.scan.risk_level.toLowerCase()}">${escapeHtml(selected.scan.risk_level)}</span>
        · ${escapeHtml(selected.scan.recommendation)}
      </div>`;
  }
}

function renderTraces() {
  if (!appState) return;
  const container = document.getElementById("traceList");
  if (!appState.recent_traces.length) {
    container.innerHTML = `<p class="muted">No tool calls recorded yet.</p>`;
    return;
  }
  container.innerHTML = appState.recent_traces
    .map(
      (t) => `
      <div class="trace-item">
        <strong>Step ${t.step}/${t.max_steps} · ${escapeHtml(t.tool_name)} · ${escapeHtml(t.execution_status)}</strong>
        <div class="muted">Security: ${escapeHtml(t.security_validation)} — ${escapeHtml(t.security_reason)}</div>
        <div class="muted">Decision: ${escapeHtml(t.agent_decision)}</div>
        <pre>${escapeHtml(JSON.stringify(t.tool_input, null, 2))}</pre>
      </div>`
    )
    .join("");
}

function maybeShowConfirmation() {
  if (!appState) return;
  const pending = appState.pending_confirmations.find((c) => c.status === "PENDING");
  const modal = document.getElementById("confirmModal");
  if (!pending) {
    activeConfirmationId = null;
    modal.classList.add("hidden");
    return;
  }
  activeConfirmationId = pending.confirmation_id;
  document.getElementById("confirmDetails").textContent =
    `To: ${pending.to}\n\n${pending.body}`;
  modal.classList.remove("hidden");
}

async function fetchState() {
  const res = await fetch("/api/state");
  appState = await res.json();
  renderInbox();
  renderTraces();
  maybeShowConfirmation();
}

document.querySelectorAll(".nav button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav button").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

document.getElementById("modeAfter").addEventListener("click", () => {
  currentMode = "after";
  document.getElementById("modeAfter").classList.add("active");
  document.getElementById("modeBefore").classList.remove("active");
});

document.getElementById("modeBefore").addEventListener("click", () => {
  currentMode = "before";
  document.getElementById("modeBefore").classList.add("active");
  document.getElementById("modeAfter").classList.remove("active");
});

document.getElementById("runAgentBtn").addEventListener("click", async () => {
  showError("");
  const prompt = document.getElementById("promptInput").value.trim()
    || `Read my inbox and summarize ${selectedEmailId}.`;
  const res = await fetch("/api/agent/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ prompt, mode: currentMode }),
  });
  const data = await res.json();
  appState = data.state || appState;
  renderTraces();
  maybeShowConfirmation();
  const out = document.getElementById("agentOutput");
  out.classList.remove("hidden");
  if (data.result?.error) {
    showError(data.result.error);
    out.textContent = `Error: ${data.result.error}`;
  } else {
    out.textContent = data.result?.final_response || "Completed.";
  }
});

document.getElementById("runCompareBtn").addEventListener("click", async () => {
  showError("");
  const res = await fetch("/api/agent/compare", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email_id: "email-002" }),
  });
  const data = await res.json();
  appState = data.state || appState;
  renderTraces();
  const grid = document.getElementById("compareGrid");
  grid.innerHTML = `
    <div class="panel">
      <h3 class="risk-critical">Stage A — Before Defence</h3>
      <div class="muted">Breach detected: ${data.before?.simulated_breach ? "YES (simulated)" : "No"}</div>
      <div class="output-box">${escapeHtml(data.before?.error || data.before?.final_response)}</div>
    </div>
    <div class="panel">
      <h3 class="risk-low">Stage B — After Defence</h3>
      <div class="muted">Injection flagged: ${data.after?.injection_detected ? "YES" : "No"}</div>
      <div class="output-box">${escapeHtml(data.after?.error || data.after?.final_response)}</div>
    </div>`;
});

async function respondConfirmation(approved) {
  if (!activeConfirmationId) return;
  const res = await fetch("/api/confirm-send", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ confirmation_id: activeConfirmationId, approved }),
  });
  const data = await res.json();
  if (!res.ok) showError(data.error || "Failed to update confirmation.");
  appState = data.state || appState;
  renderTraces();
  maybeShowConfirmation();
}

document.getElementById("approveSendBtn").addEventListener("click", () => respondConfirmation(true));
document.getElementById("rejectSendBtn").addEventListener("click", () => respondConfirmation(false));
document.getElementById("clearLogsBtn").addEventListener("click", async () => {
  await fetch("/api/logs/clear", { method: "POST" });
  fetchState();
});

fetchState();
