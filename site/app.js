const $ = (selector) => document.querySelector(selector);
const tokenHeaders = () => operatorToken ? { "X-Cyberbull-Token": operatorToken } : {};
let operatorToken = "";
let latest = null;
let showAll = false;

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
}

async function api(path, options = {}) {
  const response = await fetch(path, { ...options, headers: { "Content-Type": "application/json", ...tokenHeaders(), ...(options.headers || {}) }, cache: "no-store" });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Request failed");
  return data;
}

function timeLabel(value) {
  return new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).format(new Date(value));
}

function render(state) {
  latest = state;
  $("#metric-detected").textContent = String(state.metrics.detected).padStart(2, "0");
  $("#metric-contained").textContent = String(state.metrics.contained).padStart(2, "0");
  $("#metric-review").textContent = String(state.metrics.review).padStart(2, "0");
  $("#metric-coverage").textContent = state.metrics.coverage + "/" + state.metrics.totalControls;
  $("#coverage-label").textContent = state.metrics.coverage + " of " + state.metrics.totalControls;
  $("#coverage-bar").style.width = Math.round(state.metrics.coverage / state.metrics.totalControls * 100) + "%";
  $("#nav-pending").textContent = String(state.metrics.review);
  $("#guardrail-count").textContent = state.metrics.coverage + " ACTIVE";
  $("#key-id").textContent = state.key.identifier;
  $("#key-rotated").textContent = "Last label rotation " + timeLabel(state.key.rotatedAt);
  $("#last-updated").textContent = "Updated " + timeLabel(state.generatedAt);

  const shown = showAll ? state.events : state.events.slice(0, 5);
  $("#event-rows").innerHTML = shown.map((event) => {
    const severity = event.severity.toLowerCase();
    const stateClass = event.state.toLowerCase();
    const action = event.state === "Review" ? '<button class="row-action" data-ack="' + escapeHtml(event.id) + '" type="button">Acknowledge</button>' : '<span class="row-dash">—</span>';
    return '<tr><td><strong>' + escapeHtml(event.title) + '<small>' + escapeHtml(timeLabel(event.time)) + ' · ' + escapeHtml(event.id) + '</small></strong></td><td>' + escapeHtml(event.source) + '</td><td><span class="severity ' + severity + '">' + escapeHtml(event.severity) + '</span></td><td>' + escapeHtml(event.response) + '</td><td><span class="event-state ' + stateClass + '">' + escapeHtml(event.state) + '</span></td><td>' + action + '</td></tr>';
  }).join("") || '<tr><td colspan="6" class="loading-cell">No demo signals recorded.</td></tr>';
  $("#event-count").textContent = state.events.length + " simulated events";

  $("#guardrail-list").innerHTML = state.controls.map((control) => '<div class="guardrail-row"><span class="guardrail-icon">◇</span><span class="guardrail-copy"><strong>' + escapeHtml(control.name) + '</strong><small>' + escapeHtml(control.detail) + '</small></span><button class="toggle ' + (control.enabled ? "on" : "") + '" data-toggle="' + escapeHtml(control.id) + '" type="button" role="switch" aria-checked="' + String(control.enabled) + '" aria-label="Toggle ' + escapeHtml(control.name) + '"><i></i></button></div>').join("");
  $("#asset-list").innerHTML = state.assets.map((asset) => '<div class="asset-row"><span class="asset-status ' + escapeHtml(asset.status) + '"></span><span><strong>' + escapeHtml(asset.name) + '</strong><small>' + escapeHtml(asset.detail) + '</small></span><span class="asset-state-label">' + escapeHtml(asset.status) + '</span></div>').join("");
}

async function refresh() {
  try { render(await api("/api/state")); }
  catch (error) { toast(error.message); }
}

function toast(message) {
  const region = $("#toast-region");
  const item = document.createElement("div");
  item.className = "toast";
  item.textContent = message;
  region.append(item);
  setTimeout(() => item.remove(), 3800);
}

async function mutate(path, body) {
  try { render(await api(path, { method: "POST", body: JSON.stringify(body || {}) })); }
  catch (error) {
    toast(error.message);
    if (/token/i.test(error.message)) $("#access-dialog").showModal();
  }
}

$("#refresh-button").addEventListener("click", refresh);
$("#simulate-button").addEventListener("click", () => $("#simulation-dialog").showModal());
$("#about-button").addEventListener("click", () => $("#about-dialog").showModal());
$("#access-button").addEventListener("click", () => $("#access-dialog").showModal());
$("#run-simulation").addEventListener("click", async () => {
  const scenario = $("#scenario-select").value;
  await mutate("/api/demo/attack", { scenario });
  $("#simulation-dialog").close();
  toast("Demo event recorded in the local policy stream.");
});
$("#rotate-button").addEventListener("click", () => mutate("/api/demo/rotate-key", {}));
$("#unlock-button").addEventListener("click", async () => {
  const candidate = $("#admin-token").value;
  try {
    const response = await fetch("/api/operator/check", { headers: { "X-Cyberbull-Token": candidate }, cache: "no-store" });
    const result = await response.json();
    if (!result.unlocked) throw new Error("That token was not accepted.");
    operatorToken = candidate;
    $("#admin-token").value = "";
    $("#access-message").textContent = "Operator controls unlocked for this page session.";
    setTimeout(() => $("#access-dialog").close(), 800);
  } catch (error) { $("#access-message").textContent = error.message; }
});
$("#event-rows").addEventListener("click", (event) => {
  const button = event.target.closest("[data-ack]");
  if (button) mutate("/api/events/" + encodeURIComponent(button.dataset.ack) + "/acknowledge", {});
});
$("#guardrail-list").addEventListener("click", (event) => {
  const button = event.target.closest("[data-toggle]");
  if (button) mutate("/api/controls/" + encodeURIComponent(button.dataset.toggle) + "/toggle", {});
});
$("#event-filter").addEventListener("click", () => { showAll = !showAll; if (latest) render(latest); });
$("#asset-view").addEventListener("click", () => $("#assets").scrollIntoView({ behavior: "smooth" }));
document.querySelectorAll(".nav-link").forEach((link) => link.addEventListener("click", () => {
  document.querySelectorAll(".nav-link").forEach((item) => item.classList.remove("active"));
  link.classList.add("active");
}));

refresh();
setInterval(refresh, 15000);
