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
  const activeControls = state.controls.filter((control) => control.enabled).length;
  const reviewCount = state.events.filter((event) => event.state === "Review").length;
  const containedCount = state.events.filter((event) => event.state === "Contained").length;
  const displayedEvents = showAllEvents ? state.events : state.events.slice(0, 5);

  element("metric-detected").textContent = String(state.events.length).padStart(2, "0");
  element("metric-contained").textContent = String(containedCount).padStart(2, "0");
  element("metric-review").textContent = String(reviewCount).padStart(2, "0");
  element("metric-coverage").textContent = activeControls + "/" + state.controls.length;
  element("coverage-label").textContent = activeControls + " of " + state.controls.length;
  element("coverage-bar").style.width = Math.round(activeControls / state.controls.length * 100) + "%";
  element("nav-pending").textContent = String(reviewCount);
  element("guardrail-count").textContent = activeControls + " ACTIVE";
  element("key-id").textContent = "DEMO-EPOCH-" + String(state.keyEpoch).padStart(3, "0");
  element("key-rotated").textContent = "Last label rotation " + timeLabel(state.keyRotatedAt);
  element("last-updated").textContent = "Updated " + timeLabel(new Date().toISOString());
  element("event-count").textContent = state.events.length + " simulated events";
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
  const details = scenarios[scenario];
  if (!details) return;
  state.events.unshift({ id: createId(), time: new Date().toISOString(), title: details[0], source: details[1], severity: details[2], response: details[3], state: details[4] });
  state.events = state.events.slice(0, 40);
  render();
  toast("Demo signal added to this browser session.");
}

element("refresh-button").addEventListener("click", () => { render(); toast("Dashboard refreshed from local demo state."); });
element("simulate-button").addEventListener("click", () => element<HTMLDialogElement>("simulation-dialog").showModal());
element("about-button").addEventListener("click", () => element<HTMLDialogElement>("about-dialog").showModal());
element("access-button").addEventListener("click", () => element<HTMLDialogElement>("access-dialog").showModal());
element("media-help-button").addEventListener("click", () => element<HTMLDialogElement>("media-dialog").showModal());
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
element("unlock-button").addEventListener("click", () => {
  element("access-message").textContent = "This static prototype has no authenticated operator actions.";
});
element("event-rows").addEventListener("click", (event: MouseEvent) => {
  if (!(event.target instanceof Element)) return;
  const button = event.target.closest<HTMLButtonElement>("[data-ack]");
  const item = button?.dataset.ack;
  if (!item) return;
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
document.querySelectorAll<HTMLAnchorElement>(".nav-link").forEach((link) => link.addEventListener("click", () => {
  document.querySelectorAll(".nav-link").forEach((item) => item.classList.remove("active"));
  link.classList.add("active");
}));

render();
