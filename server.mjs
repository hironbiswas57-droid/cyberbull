import { createServer } from "node:http";
import { appendFile, mkdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { fileURLToPath } from "node:url";
import { Pool } from "pg";
import { WebSocketServer, WebSocket } from "ws";

const root = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.join(root, "dist");
const port = Number(process.env.PORT || 3000);
const production = process.env.NODE_ENV === "production";
const adminToken = process.env.CYBERBULL_ADMIN_TOKEN || "";
const ingestToken = process.env.CYBERBULL_INGEST_TOKEN || "";
const databaseUrl = process.env.DATABASE_URL || "";
const dataDir = path.resolve(process.env.CYBERBULL_DATA_DIR || path.join(root, "data"));
const eventLog = path.join(dataDir, "events.jsonl");
const now = () => new Date().toISOString();
const eventId = () => "CB-" + randomBytes(8).toString("hex").toUpperCase();
const rateBuckets = new Map();
const allowedOrigin = process.env.CYBERBULL_ALLOWED_ORIGIN || "";
const streamServer = new WebSocketServer({ noServer: true, maxPayload: 1024, perMessageDeflate: false, clientTracking: true });

const controls = [
  { id: "prompt", name: "Prompt boundary checks", detail: "Flag untrusted instructions in attached context", enabled: true },
  { id: "integrity", name: "Guardrail integrity watch", detail: "Record unexpected policy changes for review", enabled: true },
  { id: "mail", name: "Inbound abuse rate limit", detail: "Contain simulated phishing and spam bursts", enabled: true },
  { id: "regression", name: "Response regression gate", detail: "Hold simulated unsafe response changes", enabled: true },
];
const assets = [
  ["Model gateway", "AI inference", "review"], ["Guardrail policy", "Rules and prompts", "review"],
  ["Source repository", "Build integrity", "review"], ["Mailbox ingress", "Phishing signals", "review"],
  ["Legacy protocols", "Network services", "review"], ["Data services", "Databases and storage", "review"],
  ["Connected endpoints", "Device telemetry", "review"],
].map(([name, detail, status]) => ({ name, detail, status }));

const pool = databaseUrl ? new Pool({ connectionString: databaseUrl, ssl: process.env.PGSSL === "disable" ? false : process.env.PGSSL === "require" ? { rejectUnauthorized: true } : undefined, max: 4 }) : null;
let storageReady = false;
let storageError = "";

async function initStore() {
  if (pool) {
    await pool.query("CREATE TABLE IF NOT EXISTS cyberbull_events (id TEXT PRIMARY KEY, occurred_at TIMESTAMPTZ NOT NULL, source TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', reviewed_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now())");
    await pool.query("CREATE TABLE IF NOT EXISTS cyberbull_audit (id TEXT PRIMARY KEY, event_id TEXT NOT NULL, occurred_at TIMESTAMPTZ NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL)");
    storageReady = true;
    return;
  }
  if (production) {
    storageError = "DATABASE_URL is required for hosted live event storage.";
    return;
  }
  await mkdir(dataDir, { recursive: true });
  storageReady = true;
}

const safeEqual = (provided, expected) => {
  if (!expected) return !production;
  const a = Buffer.from(provided || "");
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
};
const bearer = (req) => {
  const value = String(req.headers.authorization || "");
  return value.startsWith("Bearer ") ? value.slice(7) : "";
};
const isAdmin = (req) => safeEqual(bearer(req), adminToken);
const isConnector = (req) => safeEqual(bearer(req), ingestToken);

function headers(origin = "") {
  const result = {
    "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  };
  if (origin && allowedOrigin && origin === allowedOrigin) {
    result["Access-Control-Allow-Origin"] = allowedOrigin;
    result["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
    result["Access-Control-Allow-Headers"] = "Authorization, Content-Type";
    result.Vary = "Origin";
  }
  return result;
}
function send(res, status, body, origin = "") { res.writeHead(status, headers(origin)); res.end(JSON.stringify(body)); }

function rateLimited(req) {
  const key = req.socket.remoteAddress || "unknown";
  const stamp = Date.now();
  const recent = (rateBuckets.get(key) || []).filter((time) => stamp - time < 60_000);
  if (recent.length >= 60) return true;
  recent.push(stamp); rateBuckets.set(key, recent); return false;
}
async function readJson(req) {
  if (!String(req.headers["content-type"] || "").toLowerCase().startsWith("application/json")) throw new Error("Send JSON with Content-Type: application/json.");
  let body = "";
  for await (const chunk of req) { body += chunk; if (Buffer.byteLength(body) > 8192) throw new Error("Request is too large."); }
  try { return body ? JSON.parse(body) : {}; } catch { throw new Error("Request JSON is invalid."); }
}

function validateEvent(input) {
  const signals = {
    defender_scan_clear: ["device_scan", "low", "Windows Defender quick scan completed with no new detection records reported."],
    defender_scan_detections: ["device_scan", "high", "Windows Defender quick scan reported detection records. Review them locally in Windows Security."],
    defender_scan_incomplete: ["device_scan", "medium", "Windows Defender quick scan completion was not confirmed before the local wait limit."],
    prompt_injection_signal: ["guardrail", "high", "AI application reported a prompt-injection risk signal."],
    guardrail_policy_drift: ["guardrail", "high", "AI application reported a guardrail policy change."],
    agent_tool_anomaly: ["agent_behavior", "medium", "AI application reported an unusual agent tool-call pattern."],
    phishing_pattern: ["phishing_signal", "medium", "Connector reported a phishing-pattern signal."],
    malware_verdict: ["malware_signal", "high", "Connector reported a malware verdict."],
    repository_policy_change: ["repository_integrity", "medium", "Connector reported a repository policy change."],
    network_reputation_signal: ["network_signal", "medium", "Collector reported a network reputation signal."],
    network_connection_volume_spike: ["network_signal", "medium", "Authorized network metadata collector reported an unusual connection volume."],
    network_failed_connection_burst: ["network_signal", "medium", "Authorized network metadata collector reported a high ratio of failed or unanswered connections."],
    device_posture_check: ["device_posture", "low", "Device connector reported a posture check result."],
  };
  const sources = new Set(["windows_defender", "android_file_scan", "ios_posture", "ai_agent_sdk", "git_provider", "email_provider", "network_collector"]);
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("Event must be an object.");
  const signal = signals[input.code];
  if (!signal) throw new Error("Unsupported signal code.");
  if (!sources.has(input.source)) throw new Error("Unsupported event source.");
  const sourceCodes = {
    windows_defender: ["defender_scan_clear", "defender_scan_detections", "defender_scan_incomplete"],
    ai_agent_sdk: ["prompt_injection_signal", "guardrail_policy_drift", "agent_tool_anomaly"],
    android_file_scan: ["device_posture_check", "malware_verdict"],
    ios_posture: ["device_posture_check"],
    git_provider: ["repository_policy_change"],
    email_provider: ["phishing_pattern", "malware_verdict"],
    network_collector: ["network_reputation_signal", "network_connection_volume_spike", "network_failed_connection_burst", "phishing_pattern", "malware_verdict"],
  };
  if (!sourceCodes[input.source].includes(input.code)) throw new Error("Signal code is not permitted for this source.");
  const count = input.count === undefined ? undefined : Number(input.count);
  if (count !== undefined && (!Number.isInteger(count) || count < 0 || count > 9999)) throw new Error("Count must be a whole number between 0 and 9999.");
  const countText = input.code === "defender_scan_detections" && count !== undefined ? ` Reported record count: ${count}.` : "";
  return { id: eventId(), occurredAt: now(), source: input.source, category: signal[0], severity: signal[1], summary: signal[2] + countText, status: "open" };
}

async function appendEvent(event) {
  if (!storageReady) throw new Error(storageError || "Event storage is unavailable.");
  if (pool) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("INSERT INTO cyberbull_events (id, occurred_at, source, category, severity, summary, status) VALUES ($1,$2,$3,$4,$5,$6,$7)", [event.id, event.occurredAt, event.source, event.category, event.severity, event.summary, event.status]);
      await client.query("INSERT INTO cyberbull_audit (id,event_id,occurred_at,action,actor) VALUES ($1,$2,$3,$4,$5)", [eventId(), event.id, event.occurredAt, "event_ingested", event.source]);
      await client.query("COMMIT");
    } catch (error) { await client.query("ROLLBACK"); throw error; }
    finally { client.release(); }
  } else {
    await appendFile(eventLog, JSON.stringify({ ...event, recordType: "event" }) + "\n" + JSON.stringify({ recordType: "audit", id: eventId(), eventId: event.id, occurredAt: event.occurredAt, action: "event_ingested", actor: event.source }) + "\n", { encoding: "utf8", mode: 0o600 });
  }
}

async function listEvents(limit = 100) {
  if (!storageReady) return [];
  if (pool) {
    const result = await pool.query("SELECT id, occurred_at AS \"occurredAt\", source, category, severity, summary, status FROM cyberbull_events ORDER BY occurred_at DESC LIMIT $1", [limit]);
    return result.rows;
  }
  let raw;
  try { raw = await readFile(eventLog, "utf8"); }
  catch (error) { if (error.code === "ENOENT") return []; throw error; }
  const latest = new Map();
  for (const line of raw.split(/\r?\n/)) {
    if (!line) continue;
    try { const record = JSON.parse(line); if (record.recordType !== "audit") latest.set(record.id, { ...(latest.get(record.id) || {}), ...record }); } catch { /* tolerate a partial final line */ }
  }
  return [...latest.values()].sort((a, b) => b.occurredAt.localeCompare(a.occurredAt)).slice(0, limit);
}

async function acknowledge(id) {
  if (!storageReady) throw new Error(storageError || "Event storage is unavailable.");
  if (pool) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await client.query("UPDATE cyberbull_events SET status='reviewed', reviewed_at=now() WHERE id=$1 RETURNING id", [id]);
      if (!result.rowCount) { await client.query("ROLLBACK"); return false; }
      await client.query("INSERT INTO cyberbull_audit (id,event_id,occurred_at,action,actor) VALUES ($1,$2,$3,$4,$5)", [eventId(), id, now(), "event_acknowledged", "operator"]);
      await client.query("COMMIT");
      return true;
    } catch (error) { await client.query("ROLLBACK"); throw error; }
    finally { client.release(); }
  }
  const old = (await listEvents(10_000)).find((item) => item.id === id);
  if (!old) return false;
  const reviewedAt = now();
  await appendFile(eventLog, JSON.stringify({ ...old, status: "reviewed", reviewedAt, recordType: "event" }) + "\n" + JSON.stringify({ recordType: "audit", id: eventId(), eventId: id, occurredAt: reviewedAt, action: "event_acknowledged", actor: "operator" }) + "\n", { encoding: "utf8", mode: 0o600 });
  return true;
}

async function listAudit(limit = 100) {
  if (!storageReady) return [];
  if (pool) {
    const result = await pool.query("SELECT id, event_id AS \"eventId\", occurred_at AS \"occurredAt\", action, actor FROM cyberbull_audit ORDER BY occurred_at DESC LIMIT $1", [limit]);
    return result.rows;
  }
  let raw;
  try { raw = await readFile(eventLog, "utf8"); } catch (error) { if (error.code === "ENOENT") return []; throw error; }
  return raw.split(/\r?\n/).filter(Boolean).flatMap((line) => {
    try { const record = JSON.parse(line); return record.recordType === "audit" ? [record] : []; } catch { return []; }
  }).reverse().slice(0, limit);
}

function statePayload(events) {
  return { mode: "live", storage: pool ? "postgres" : "local-file", generatedAt: now(), metrics: { detected: events.length, contained: events.filter((event) => event.status === "reviewed").length, review: events.filter((event) => event.status === "open").length, coverage: 0, totalControls: controls.length }, events, controls, assets, key: { identifier: "Not connected", rotatedAt: null } };
}

const server = createServer(async (req, res) => {
  const origin = String(req.headers.origin || "");
  try {
  const url = new URL(req.url || "/", "http://localhost");
  if (origin && allowedOrigin && origin !== allowedOrigin) return send(res, 403, { error: "Origin is not allowed." }, origin);
  if (req.method === "OPTIONS" && url.pathname.startsWith("/api/")) { res.writeHead(204, headers(origin)); return res.end(); }

  if (req.method === "GET" && url.pathname === "/healthz") return send(res, storageReady ? 200 : 503, { status: storageReady ? "ok" : "degraded", storageReady, message: storageError || undefined }, origin);
  if (req.method === "GET" && url.pathname === "/api/v1/operator/check") {
    const authenticated = isAdmin(req);
    return send(res, authenticated ? 200 : 401, { authenticated }, origin);
  }
  if (req.method === "GET" && url.pathname === "/api/v1/state") {
    if (!isAdmin(req)) return send(res, 401, { error: "Operator token required." }, origin);
    if (!storageReady) return send(res, 503, { error: storageError || "Event storage unavailable." }, origin);
    return send(res, 200, statePayload(await listEvents()), origin);
  }
  if (req.method === "GET" && url.pathname === "/api/v1/audit") {
    if (!isAdmin(req)) return send(res, 401, { error: "Operator token required." }, origin);
    return send(res, 200, { items: await listAudit() }, origin);
  }
  if (req.method === "POST" && url.pathname === "/api/v1/events/ingest") {
    if (!isConnector(req)) return send(res, 401, { error: "Connector token required." }, origin);
    if (rateLimited(req)) return send(res, 429, { error: "Rate limit reached. Retry later." }, origin);
    try {
      const event = validateEvent(await readJson(req));
      await appendEvent(event);
      void broadcastState();
      return send(res, 201, { accepted: true, id: event.id, occurredAt: event.occurredAt }, origin);
    } catch (error) {
      const unavailable = !storageReady || error.message?.includes("storage") || error.message?.includes("DATABASE_URL");
      if (unavailable) return send(res, 503, { error: "Event storage is unavailable." }, origin);
      return send(res, 400, { error: error.message || "Event rejected." }, origin);
    }
  }
  const ackMatch = url.pathname.match(/^\/api\/v1\/events\/([A-Z0-9-]+)\/acknowledge$/);
  if (req.method === "POST" && ackMatch) {
    if (!isAdmin(req)) return send(res, 401, { error: "Operator token required." }, origin);
    if (rateLimited(req)) return send(res, 429, { error: "Rate limit reached. Retry later." }, origin);
    try {
      if (!(await acknowledge(ackMatch[1]))) return send(res, 404, { error: "Event not found." }, origin);
      void broadcastState();
      return send(res, 200, statePayload(await listEvents()), origin);
    } catch { return send(res, 503, { error: "Event storage is unavailable." }, origin); }
  }
  if (url.pathname.startsWith("/api/")) return send(res, 404, { error: "Endpoint not found." }, origin);

  if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "Method not allowed." }, origin);
  let requested;
  try { requested = url.pathname === "/" ? "/index.html" : decodeURIComponent(url.pathname); }
  catch { return send(res, 400, { error: "Invalid path." }, origin); }
  const file = path.resolve(webRoot, "." + requested);
  if (!file.startsWith(webRoot + path.sep)) return send(res, 404, { error: "Not found." }, origin);
  try {
    if (!(await stat(file)).isFile()) return send(res, 404, { error: "Not found." }, origin);
    const ext = path.extname(file).toLowerCase();
    const types = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".json": "application/json; charset=utf-8", ".zip": "application/zip" };
    const content = await readFile(file);
    res.writeHead(200, { ...headers(origin), "Content-Type": types[ext] || "application/octet-stream", "Content-Length": content.length, "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=300" });
    if (req.method === "HEAD") return res.end();
    res.end(content);
  } catch { send(res, 404, { error: "Not found." }, origin); }
  } catch {
    if (!res.headersSent) send(res, 500, { error: "Request could not be completed." }, origin);
    else res.destroy();
  }
});

server.on("upgrade", (req, socket, head) => {
  let pathname = "";
  try { pathname = new URL(req.url || "/", "http://localhost").pathname; }
  catch { socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"); socket.destroy(); return; }
  if (pathname !== "/api/v1/stream") {
    socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n"); socket.destroy(); return;
  }
  const origin = String(req.headers.origin || "");
  const sameLocalOrigin = !production && Boolean(origin) && origin === `http://${req.headers.host}`;
  if ((production && (!allowedOrigin || origin !== allowedOrigin)) || (!production && origin && !sameLocalOrigin)) {
    socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"); socket.destroy(); return;
  }
  if (streamServer.clients.size >= 50) {
    socket.write("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"); socket.destroy(); return;
  }
  streamServer.handleUpgrade(req, socket, head, (client) => streamServer.emit("connection", client, req));
});

const streamAuthenticated = new WeakSet();
streamServer.on("connection", (client) => {
  const authDeadline = setTimeout(() => { if (!streamAuthenticated.has(client)) client.close(1008, "Authentication required"); }, 5000);
  client.on("message", async (data) => {
    if (streamAuthenticated.has(client)) { client.close(1008, "Read-only stream"); return; }
    try {
      const message = JSON.parse(data.toString());
      if (message.type !== "authenticate" || typeof message.token !== "string" || message.token.length > 512 || !safeEqual(message.token, adminToken)) {
        client.close(1008, "Invalid operator token"); return;
      }
      clearTimeout(authDeadline);
      streamAuthenticated.add(client);
      client.send(JSON.stringify({ type: "ready" }));
      if (storageReady && client.readyState === WebSocket.OPEN) client.send(JSON.stringify({ type: "state", state: statePayload(await listEvents()) }));
    } catch { client.close(1008, "Invalid authentication message"); }
  });
  client.on("close", () => clearTimeout(authDeadline));
  client.on("error", () => clearTimeout(authDeadline));
});

async function broadcastState() {
  if (!storageReady || streamServer.clients.size === 0) return;
  try {
    const payload = JSON.stringify({ type: "state", state: statePayload(await listEvents()) });
    for (const client of streamServer.clients) {
      if (!streamAuthenticated.has(client) || client.readyState !== WebSocket.OPEN) continue;
      if (client.bufferedAmount > 1_048_576) { client.close(1013, "Slow consumer"); continue; }
      client.send(payload, (error) => { if (error) client.terminate(); });
    }
  } catch { /* HTTP state and audit endpoints remain the source of truth. */ }
}

await initStore();
if (production && !adminToken) console.warn("CYBERBULL_ADMIN_TOKEN is unset; operator routes fail closed.");
if (production && !ingestToken) console.warn("CYBERBULL_INGEST_TOKEN is unset; connector ingestion fails closed.");
if (!storageReady) console.warn(storageError);
server.listen(port, production ? "0.0.0.0" : "127.0.0.1", () => console.log("Cyberbull API listening on " + port));
async function close() {
  for (const client of streamServer.clients) client.close(1001, "Server shutting down");
  streamServer.close();
  server.close();
  if (pool) await pool.end();
}
process.on("SIGINT", close);
process.on("SIGTERM", close);
