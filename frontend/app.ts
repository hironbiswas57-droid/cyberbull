type Severity = "High" | "Medium" | "Low";
type EventState = "Review" | "Contained" | "Acknowledged";
type AssetState = "protected" | "watch" | "review";
type Scenario = "prompt_injection" | "policy_drift" | "phishing_burst" | "model_regression" | "key_anomaly";

interface ThreatEvent {
  id: string;
  time: string;
  title: string;
  source: string;
  severity: Severity;
  response: string;
  state: EventState;
}

interface GuardrailControl {
  id: string;
  name: string;
  detail: string;
  enabled: boolean;
}

interface ProtectedAsset {
  name: string;
  detail: string;
  status: AssetState;
}

interface DashboardState {
  events: ThreatEvent[];
  controls: GuardrailControl[];
  assets: ProtectedAsset[];
  keyEpoch: number;
  keyRotatedAt: string;
}

interface ApiEvent {
  id: string;
  occurredAt: string;
  source: string;
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  summary: string;
  status: "open" | "reviewed";
}

interface ApiState {
  mode: "live";
  generatedAt: string;
  metrics: { detected: number; contained: number; review: number; coverage: number; totalControls: number };
  events: ApiEvent[];
}

const appWindow = window as Window & { CYBERBULL_CONFIG?: { apiBase?: string } };

const element = <T extends HTMLElement>(id: string): T => {
  const found = document.getElementById(id);
  if (!found) throw new Error("Missing dashboard element: #" + id);
  return found as T;
};

const escapeHtml = (value: string): string => value.replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[char] as string);

const timeLabel = (value: string): string => new Intl.DateTimeFormat(undefined, {
  hour: "2-digit", minute: "2-digit",
}).format(new Date(value));

const createId = (): string => "EVT-" + Math.random().toString(16).slice(2, 8).toUpperCase();

const state: DashboardState = {
  events: [
    { id: "EVT-31A8B2", time: new Date(Date.now() - 3 * 60_000).toISOString(), title: "Indirect instruction in retrieved content", source: "Model gateway", severity: "High", response: "Held for review", state: "Review" },
    { id: "EVT-29C17D", time: new Date(Date.now() - 18 * 60_000).toISOString(), title: "Unexpected guardrail policy change", source: "Source repository", severity: "High", response: "Change quarantined", state: "Contained" },
    { id: "EVT-151F43", time: new Date(Date.now() - 42 * 60_000).toISOString(), title: "Inbound message burst pattern", source: "Mailbox ingress", severity: "Medium", response: "Rate limit applied", state: "Contained" },
    { id: "EVT-07D18E", time: new Date(Date.now() - 63 * 60_000).toISOString(), title: "Response regression threshold crossed", source: "Model gateway", severity: "Medium", response: "Owner review queued", state: "Review" },
  ],
  controls: [
    { id: "prompt", name: "Prompt boundary checks", detail: "Flag untrusted instructions in attached context", enabled: true },
    { id: "integrity", name: "Guardrail integrity watch", detail: "Record unexpected policy changes for review", enabled: true },
    { id: "mail", name: "Inbound abuse rate limit", detail: "Contain simulated phishing and spam bursts", enabled: true },
    { id: "regression", name: "Response regression gate", detail: "Hold simulated unsafe response changes", enabled: true },
  ],
  assets: [
    { name: "Model gateway", detail: "AI inference", status: "protected" },
    { name: "Guardrail policy", detail: "Rules and prompts", status: "protected" },
    { name: "Source repository", detail: "Build integrity", status: "watch" },
    { name: "Mailbox ingress", detail: "Phishing signals", status: "watch" },
    { name: "Legacy protocols", detail: "Network services", status: "review" },
    { name: "Data services", detail: "Databases and storage", status: "watch" },
    { name: "Connected endpoints", detail: "Device telemetry", status: "review" },
  ],
  keyEpoch: 1,
  keyRotatedAt: new Date().toISOString(),
};

const scenarios: Record<Scenario, [string, string, Severity, string, EventState]> = {
  prompt_injection: ["Indirect instruction in retrieved content", "Model gateway", "High", "Held for review", "Review"],
  policy_drift: ["Unexpected guardrail policy change", "Source repository", "High", "Change quarantined", "Contained"],
  phishing_burst: ["Inbound message burst pattern", "Mailbox ingress", "Medium", "Rate limit applied", "Contained"],
  model_regression: ["Response regression threshold crossed", "Model gateway", "Medium", "Owner review queued", "Review"],
  key_anomaly: ["Unusual key access pattern", "Data services", "High", "Access held for review", "Review"],
};

let showAllEvents = false;
let operatorToken = "";
let liveState: ApiState | null = null;
const configuredApi = appWindow.CYBERBULL_CONFIG?.apiBase || "";
const apiBase = configuredApi === "same-origin" ? window.location.origin : configuredApi.replace(/\/$/, "");

async function apiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(apiBase + path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(operatorToken ? { Authorization: "Bearer " + operatorToken } : {}), ...(options.headers || {}) },
    cache: "no-store",
  });
  const body = await response.json() as T & { error?: string };
  if (!response.ok) throw new Error(body.error || "Backend request failed.");
  return body;
}

function lockLiveView(): void {
  operatorToken = "";
  liveState = null;
  element<HTMLInputElement>("admin-token").value = "";
  element("access-description").textContent = apiBase ? "Enter the operator token supplied by the backend owner. It stays in page memory for this session." : "No backend URL is configured in this static build. The dashboard remains in demo mode.";
  element("unlock-button").textContent = "Connect to backend";
  render();
}

async function refreshLive(): Promise<void> {
  if (!apiBase || !operatorToken) return;
  try { liveState = await apiRequest<ApiState>("/api/v1/state"); render(); }
  catch (error) { toast(error instanceof Error ? error.message : "Backend refresh failed."); }
}

function toast(message: string): void {
  const region = element("toast-region");
  const item = document.createElement("div");
  item.className = "toast";
  item.setAttribute("role", "status");
  item.textContent = message;
  region.append(item);
  window.setTimeout(() => item.remove(), 3800);
}

function render(): void {
  const demoEvents = state.events;
  const activeControls = state.controls.filter((control) => control.enabled).length;
  const events = liveState ? liveState.events.map((event): ThreatEvent => ({
    id: event.id,
    time: event.occurredAt,
    title: event.summary,
    source: event.source,
    severity: event.severity === "critical" ? "High" : event.severity[0].toUpperCase() + event.severity.slice(1) as Severity,
    response: event.status === "open" ? "Owner review queued" : "Reviewed by operator",
    state: event.status === "open" ? "Review" : "Acknowledged",
  })) : demoEvents;
  const reviewCount = liveState ? liveState.metrics.review : events.filter((event) => event.state === "Review").length;
  const containedCount = liveState ? liveState.metrics.contained : events.filter((event) => event.state === "Contained").length;
  const detectedCount = liveState ? liveState.metrics.detected : events.length;
  const coverage = liveState ? liveState.metrics.coverage : activeControls;
  const coverageTotal = liveState ? liveState.metrics.totalControls : state.controls.length;
  const displayedEvents = showAllEvents ? events : events.slice(0, 5);

  element("telemetry-pill").innerHTML = "<i></i> " + (liveState ? "AUTHORIZED LIVE EVENTS" : "SIMULATED TELEMETRY");
  element("boundary-title").textContent = liveState ? "LIVE CONNECTOR DATA — authorized sources only." : "DEMO MODE — no live systems are connected.";
  element("boundary-description").textContent = liveState ? "Only summarized events from configured connectors are shown. Raw prompts, message bodies, source files, and credentials are not accepted by the event API." : "All events, policy actions, and key rotations below are simulated in this browser. This prototype does not inspect or protect a real model, repository, mailbox, or network.";
  element("metric-detected-label").textContent = liveState ? "LIVE EVENTS" : "DEMO SIGNALS";
  element("metric-contained-label").textContent = liveState ? "REVIEWED" : "AUTO-CONTAINED";
  element("metric-detected-foot").textContent = liveState ? "AUTHENTICATED" : "SIMULATION";
  element("metric-contained-foot").textContent = liveState ? "OPERATOR REVIEW" : "POLICY ACTION";
  element("metric-contained-note").textContent = liveState ? "Acknowledged events" : "Blocked or quarantined";
  element("metric-detected").textContent = String(detectedCount).padStart(2, "0");
  element("metric-contained").textContent = String(containedCount).padStart(2, "0");
  element("metric-review").textContent = String(reviewCount).padStart(2, "0");
  element("metric-coverage").textContent = coverage + "/" + coverageTotal;
  element("coverage-label").textContent = coverage + " of " + coverageTotal;
  element("coverage-bar").style.width = coverageTotal ? Math.round(coverage / coverageTotal * 100) + "%" : "0%";
  element("nav-pending").textContent = String(reviewCount);
  element("guardrail-count").textContent = activeControls + " ACTIVE";
  element("key-id").textContent = liveState ? "Not connected" : "DEMO-EPOCH-" + String(state.keyEpoch).padStart(3, "0");
  element("key-rotated").textContent = liveState ? "No key provider connected" : "Last label rotation " + timeLabel(state.keyRotatedAt);
  element("last-updated").textContent = "Updated " + timeLabel(liveState?.generatedAt || new Date().toISOString());
  element("event-count").textContent = events.length + (liveState ? " authorized events" : " simulated events");
  element("event-filter").setAttribute("aria-label", showAllEvents ? "Show latest five events" : "Show all events");

  element("event-rows").innerHTML = displayedEvents.map((event) => {
    const action = event.state === "Review"
      ? '<button class="row-action" data-ack="' + escapeHtml(event.id) + '" type="button">Acknowledge</button>'
      : '<span class="row-dash">—</span>';
    return '<tr><td><strong>' + escapeHtml(event.title) + '<small>' + escapeHtml(timeLabel(event.time)) + ' · ' + escapeHtml(event.id) + '</small></strong></td><td>' + escapeHtml(event.source) + '</td><td><span class="severity ' + event.severity.toLowerCase() + '">' + escapeHtml(event.severity) + '</span></td><td>' + escapeHtml(event.response) + '</td><td><span class="event-state ' + event.state.toLowerCase() + '">' + escapeHtml(event.state) + '</span></td><td>' + action + '</td></tr>';
  }).join("") || '<tr><td colspan="6" class="loading-cell">No demo signals recorded.</td></tr>';

  element("guardrail-list").innerHTML = state.controls.map((control) => '<div class="guardrail-row"><span class="guardrail-icon" aria-hidden="true">◇</span><span class="guardrail-copy"><strong>' + escapeHtml(control.name) + '</strong><small>' + escapeHtml(control.detail) + '</small></span><button class="toggle ' + (control.enabled ? "on" : "") + '" data-toggle="' + escapeHtml(control.id) + '" type="button" role="switch" aria-checked="' + String(control.enabled) + '" aria-label="Toggle ' + escapeHtml(control.name) + '"><i></i></button></div>').join("");
  element("asset-list").innerHTML = state.assets.map((asset) => '<div class="asset-row"><span class="asset-status ' + asset.status + '" aria-hidden="true"></span><span><strong>' + escapeHtml(asset.name) + '</strong><small>' + escapeHtml(asset.detail) + '</small></span><span class="asset-state-label">' + escapeHtml(asset.status) + '</span></div>').join("");
}

function simulateThreat(scenario: Scenario): void {
  if (liveState) { toast("Lock operator access before adding a browser-only demo event."); return; }
  const details = scenarios[scenario];
  if (!details) return;
  state.events.unshift({ id: createId(), time: new Date().toISOString(), title: details[0], source: details[1], severity: details[2], response: details[3], state: details[4] });
  state.events = state.events.slice(0, 40);
  render();
  toast("Demo signal added to this browser session.");
}

element("refresh-button").addEventListener("click", () => {
  if (liveState) void refreshLive();
  else { render(); toast("Dashboard refreshed from local demo state."); }
});
element("simulate-button").addEventListener("click", () => element<HTMLDialogElement>("simulation-dialog").showModal());
element("about-button").addEventListener("click", () => element<HTMLDialogElement>("about-dialog").showModal());
element("media-help-button").addEventListener("click", () => element<HTMLDialogElement>("media-dialog").showModal());
element("device-help-button").addEventListener("click", () => element<HTMLDialogElement>("device-dialog").showModal());
element("run-simulation").addEventListener("click", () => {
  const selected = element<HTMLSelectElement>("scenario-select").value as Scenario;
  simulateThreat(selected);
  element<HTMLDialogElement>("simulation-dialog").close();
});
element("rotate-button").addEventListener("click", () => {
  state.keyEpoch += 1;
  state.keyRotatedAt = new Date().toISOString();
  render();
  toast("Demo identifier rotated. No encryption key was changed.");
});
element("unlock-button").addEventListener("click", async () => {
  if (liveState) {
    lockLiveView();
    element<HTMLDialogElement>("access-dialog").close();
    toast("Operator session locked. Showing demo events.");
    return;
  }
  if (!apiBase) {
    element("access-message").textContent = "No API URL is configured. Use the local browser demo.";
    return;
  }
  const candidate = element<HTMLInputElement>("admin-token").value;
  if (!candidate) {
    element("access-message").textContent = "Enter the operator token supplied by the backend owner.";
    return;
  }
  operatorToken = candidate;
  try {
    await apiRequest<{ authenticated: boolean }>("/api/v1/operator/check");
    liveState = await apiRequest<ApiState>("/api/v1/state");
    element<HTMLInputElement>("admin-token").value = "";
    element("access-message").textContent = "Connected for this page session. The token is held in memory only.";
    render();
    window.setTimeout(() => element<HTMLDialogElement>("access-dialog").close(), 500);
  } catch (error) {
    operatorToken = "";
    liveState = null;
    element("access-message").textContent = error instanceof Error ? error.message : "Backend connection failed.";
  }
});
element("event-rows").addEventListener("click", (event: MouseEvent) => {
  if (!(event.target instanceof Element)) return;
  const button = event.target.closest<HTMLButtonElement>("[data-ack]");
  const item = button?.dataset.ack;
  if (!item) return;
  if (liveState) {
    void apiRequest<ApiState>("/api/v1/events/" + encodeURIComponent(item) + "/acknowledge", { method: "POST", body: "{}" })
      .then((data) => { liveState = data; render(); toast("Event acknowledged in the backend audit stream."); })
      .catch((error: unknown) => toast(error instanceof Error ? error.message : "Acknowledgement failed."));
    return;
  }
  const threat = state.events.find((candidate) => candidate.id === item);
  if (!threat) return;
  threat.state = "Acknowledged";
  threat.response = "Acknowledged in this demo";
  render();
  toast("Demo event acknowledged.");
});
element("guardrail-list").addEventListener("click", (event: MouseEvent) => {
  if (!(event.target instanceof Element)) return;
  const button = event.target.closest<HTMLButtonElement>("[data-toggle]");
  const id = button?.dataset.toggle;
  const control = state.controls.find((item) => item.id === id);
  if (!control) return;
  control.enabled = !control.enabled;
  render();
});
element("event-filter").addEventListener("click", () => { showAllEvents = !showAllEvents; render(); });
element("asset-view").addEventListener("click", () => element("assets").scrollIntoView({ behavior: "smooth" }));
element("date-label").textContent = new Intl.DateTimeFormat(undefined, { weekday: "long", month: "long", day: "numeric" }).format(new Date()).toUpperCase();
element("access-button").addEventListener("click", () => {
  element("access-description").textContent = liveState
    ? "This operator session is active in page memory. Lock it to return to simulated events."
    : apiBase ? "Enter the operator token supplied by the backend owner. It stays in page memory for this session." : "No backend URL is configured in this static build. The dashboard remains in demo mode.";
  element("unlock-button").textContent = liveState ? "Lock operator session" : "Connect to backend";
  element<HTMLInputElement>("admin-token").hidden = Boolean(liveState);
  element<HTMLLabelElement>("admin-token-label").hidden = Boolean(liveState);
  element("access-message").textContent = "";
  element<HTMLDialogElement>("access-dialog").showModal();
});
document.querySelectorAll<HTMLAnchorElement>(".nav-link").forEach((link) => link.addEventListener("click", () => {
  document.querySelectorAll(".nav-link").forEach((item) => item.classList.remove("active"));
  link.classList.add("active");
}));

render();
window.setInterval(() => { if (liveState) void refreshLive(); }, 15_000);
