import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.join(root, "dist");
const port = Number(process.env.PORT || 3000);
const production = process.env.NODE_ENV === "production";
const adminToken = process.env.CYBERBULL_ADMIN_TOKEN || "";
const now = () => new Date().toISOString();
const id = (prefix) => prefix + "-" + randomBytes(4).toString("hex").toUpperCase();
const controls = [
  { id: "prompt", name: "Prompt boundary checks", detail: "Flag untrusted instructions in attached context", enabled: true },
  { id: "integrity", name: "Guardrail integrity watch", detail: "Record unexpected policy changes for review", enabled: true },
  { id: "mail", name: "Inbound abuse rate limit", detail: "Contain simulated phishing and spam bursts", enabled: true },
  { id: "regression", name: "Response regression gate", detail: "Hold simulated unsafe response changes", enabled: true },
];
const assets = [
  ["Model gateway", "AI inference", "protected"], ["Guardrail policy", "Rules and prompts", "protected"],
  ["Source repository", "Build integrity", "watch"], ["Mailbox ingress", "Phishing signals", "watch"],
  ["Legacy protocols", "Network services", "review"], ["Data services", "Databases and storage", "watch"],
  ["Connected endpoints", "Device telemetry", "review"],
].map(([name, detail, status]) => ({ name, detail, status }));
const events = [
  { id: id("EVT"), time: now(), title: "Indirect instruction in retrieved content", source: "Model gateway", severity: "High", response: "Held for review", state: "Review" },
  { id: id("EVT"), time: now(), title: "Unexpected guardrail policy change", source: "Source repository", severity: "High", response: "Change quarantined", state: "Contained" },
  { id: id("EVT"), time: now(), title: "Inbound message burst pattern", source: "Mailbox ingress", severity: "Medium", response: "Rate limit applied", state: "Contained" },
  { id: id("EVT"), time: now(), title: "Response regression threshold crossed", source: "Model gateway", severity: "Medium", response: "Owner review queued", state: "Review" },
];
let keyEpoch = 1;
let keyRotated = now();
const hits = new Map();

function snapshot() {
  const contained = events.filter((e) => e.state === "Contained").length;
  const open = events.filter((e) => e.state === "Review").length;
  return { demo: true, generatedAt: now(), metrics: { detected: events.length, contained, review: open, coverage: controls.filter((c) => c.enabled).length, totalControls: controls.length }, events: events.slice(0, 12), controls, assets, key: { identifier: "DEMO-EPOCH-" + String(keyEpoch).padStart(3, "0"), rotatedAt: keyRotated } };
}

function send(res, status, body, type = "application/json; charset=utf-8") {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" });
  res.end(type.startsWith("application/json") ? JSON.stringify(body) : body);
}

function authorized(req) {
  if (!production) return true;
  if (!adminToken) return false;
  const supplied = Buffer.from(req.headers["x-cyberbull-token"] || "");
  const expected = Buffer.from(adminToken);
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

async function readJson(req) {
  if (!String(req.headers["content-type"] || "").toLowerCase().startsWith("application/json")) throw new Error("JSON required");
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (Buffer.byteLength(body) > 8192) throw new Error("Request too large");
  }
  return body ? JSON.parse(body) : {};
}

function limited(req, res) {
  const key = req.socket.remoteAddress || "unknown";
  const at = Date.now();
  const recent = (hits.get(key) || []).filter((time) => at - time < 60000);
  if (recent.length >= 40) { send(res, 429, { error: "Action limit reached. Try again shortly." }); return true; }
  recent.push(at); hits.set(key, recent); return false;
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url || "/", "http://localhost");
  if (req.method === "GET" && url.pathname === "/healthz") return send(res, 200, { status: "ok" });
  if (req.method === "GET" && url.pathname === "/api/state") return send(res, 200, snapshot());
  if (req.method === "GET" && url.pathname === "/api/operator/check") return send(res, 200, { unlocked: !production || authorized(req), tokenRequired: production });
  if (url.pathname.startsWith("/api/")) {
    if (req.method !== "POST") return send(res, 405, { error: "Method not allowed" });
    if (!authorized(req)) return send(res, 401, { error: "Operator token required for deployed changes." });
    if (limited(req, res)) return;
    try {
      const body = await readJson(req);
      if (url.pathname === "/api/demo/attack") {
        const scenarios = {
          prompt_injection: ["Indirect instruction in retrieved content", "Model gateway", "High", "Held for review", "Review"],
          policy_drift: ["Unexpected guardrail policy change", "Source repository", "High", "Change quarantined", "Contained"],
          phishing_burst: ["Inbound message burst pattern", "Mailbox ingress", "Medium", "Rate limit applied", "Contained"],
          model_regression: ["Response regression threshold crossed", "Model gateway", "Medium", "Owner review queued", "Review"],
          key_anomaly: ["Unusual key access pattern", "Data services", "High", "Access held for review", "Review"],
        };
        const row = scenarios[body.scenario];
        if (!row) return send(res, 400, { error: "Unknown demo scenario" });
        events.unshift({ id: id("EVT"), time: now(), title: row[0], source: row[1], severity: row[2], response: row[3], state: row[4] });
        return send(res, 201, snapshot());
      }
      if (url.pathname === "/api/demo/rotate-key") {
        keyEpoch += 1; keyRotated = now(); return send(res, 200, snapshot());
      }
      const toggle = url.pathname.match(/^\/api\/controls\/([a-z]+)\/toggle$/);
      if (toggle) {
        const control = controls.find((item) => item.id === toggle[1]);
        if (!control) return send(res, 404, { error: "Control not found" });
        control.enabled = !control.enabled; return send(res, 200, snapshot());
      }
      const ack = url.pathname.match(/^\/api\/events\/([A-Z0-9-]+)\/acknowledge$/);
      if (ack) {
        const event = events.find((item) => item.id === ack[1]);
        if (!event) return send(res, 404, { error: "Event not found" });
        event.state = "Acknowledged"; event.response = "Acknowledged by operator"; return send(res, 200, snapshot());
      }
      return send(res, 404, { error: "Unknown endpoint" });
    } catch (error) {
      return send(res, 400, { error: error instanceof SyntaxError ? "Invalid JSON" : error.message || "Invalid request" });
    }
  }
  if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "Method not allowed" });
  const requested = url.pathname === "/" ? "/index.html" : decodeURIComponent(url.pathname);
  const file = path.resolve(webRoot, "." + requested);
  if (!file.startsWith(webRoot + path.sep)) return send(res, 404, { error: "Not found" });
  try {
    if (!(await stat(file)).isFile()) return send(res, 404, { error: "Not found" });
    const ext = path.extname(file).toLowerCase();
    const types = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".json": "application/json; charset=utf-8", ".zip": "application/zip" };
    const content = await readFile(file);
    res.writeHead(200, { "Content-Type": types[ext] || "application/octet-stream", "Content-Length": content.length, "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=300", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" });
    if (req.method === "HEAD") return res.end();
    res.end(content);
  } catch { send(res, 404, { error: "Not found" }); }
});

server.listen(port, "0.0.0.0", () => console.log("Cyberbull prototype listening on " + port));
