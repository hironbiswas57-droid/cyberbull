/**
 * Cyberbull's independent adapter for owner-authorized Zeek conn.log JSON lines.
 * It derives coarse window counters and discards addresses and all other fields.
 * It does not open interfaces, capture packets, or retain input records.
 */

export type CyberbullNetworkSignalCode =
  | "network_connection_volume_spike"
  | "network_failed_connection_burst";

export interface ZeekWindowThresholds {
  volumeLimit: number;
  failedCountLimit: number;
  failedRatioLimit: number;
}

export interface ZeekWindowSummary {
  recordsObserved: number;
  failedOrUnanswered: number;
  failedRatio: number;
  distinctServiceLabels: number;
  signals: CyberbullNetworkSignalCode[];
}

interface SafeConnectionFields {
  proto: string;
  service: string;
  connState: string;
}

const defaultThresholds: ZeekWindowThresholds = {
  volumeLimit: 500,
  failedCountLimit: 120,
  failedRatioLimit: 0.75,
};

const failedStates = new Set(["S0", "REJ", "RSTO", "RSTR", "OTH"]);

function parseSafeFields(line: string): SafeConnectionFields | null {
  if (line.length === 0 || line.length > 16_384) return null;
  let value: unknown;
  try { value = JSON.parse(line); } catch { return null; }
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const row = value as Record<string, unknown>;
  if (typeof row.ts !== "number" || !Number.isFinite(row.ts)) return null;
  if (typeof row.proto !== "string" || !["tcp", "udp", "icmp", "icmp6"].includes(row.proto.toLowerCase())) return null;
  if (typeof row.conn_state !== "string" || row.conn_state.length > 12) return null;
  const service = typeof row.service === "string" && row.service.length <= 32 ? row.service : "unknown";
  return { proto: row.proto.toLowerCase(), service, connState: row.conn_state.toUpperCase() };
}

/** Analyze a caller-selected, bounded time window of Zeek conn.log records. */
export function summarizeZeekConnectionWindow(
  lines: Iterable<string>,
  thresholds: Partial<ZeekWindowThresholds> = {},
): ZeekWindowSummary {
  const limits = { ...defaultThresholds, ...thresholds };
  if (!Number.isInteger(limits.volumeLimit) || limits.volumeLimit < 1 ||
      !Number.isInteger(limits.failedCountLimit) || limits.failedCountLimit < 1 ||
      !Number.isFinite(limits.failedRatioLimit) || limits.failedRatioLimit < 0 || limits.failedRatioLimit > 1) {
    throw new Error("Zeek thresholds are outside their supported range.");
  }

  let recordsObserved = 0;
  let failedOrUnanswered = 0;
  const services = new Set<string>();
  for (const line of lines) {
    const fields = parseSafeFields(line);
    if (!fields) continue;
    recordsObserved += 1;
    if (failedStates.has(fields.connState)) failedOrUnanswered += 1;
    services.add(fields.service);
  }

  const failedRatio = recordsObserved ? failedOrUnanswered / recordsObserved : 0;
  const signals: CyberbullNetworkSignalCode[] = [];
  if (recordsObserved >= limits.volumeLimit) signals.push("network_connection_volume_spike");
  if (failedOrUnanswered >= limits.failedCountLimit && failedRatio >= limits.failedRatioLimit) {
    signals.push("network_failed_connection_burst");
  }
  return { recordsObserved, failedOrUnanswered, failedRatio, distinctServiceLabels: services.size, signals };
}

/** Send fixed signal codes only. Zeek records, addresses, ports, and service labels stay local. */
export async function reportZeekNetworkSignals(
  apiBase: string,
  connectorToken: string,
  signals: readonly CyberbullNetworkSignalCode[],
): Promise<number> {
  let endpoint: URL;
  try { endpoint = new URL(apiBase); } catch { throw new Error("Cyberbull API URL is invalid."); }
  const localLoopback = endpoint.protocol === "http:" && ["localhost", "127.0.0.1", "::1"].includes(endpoint.hostname);
  if (endpoint.protocol !== "https:" && !localLoopback) throw new Error("Cyberbull API must use HTTPS (localhost is allowed for development).");

  let accepted = 0;
  for (const code of [...new Set(signals)]) {
    if (code !== "network_connection_volume_spike" && code !== "network_failed_connection_burst") {
      throw new Error("Unsupported Cyberbull network signal.");
    }
    const response = await fetch(new URL("/api/v1/events/ingest", endpoint.origin), {
      method: "POST",
      headers: { Authorization: "Bearer " + connectorToken, "Content-Type": "application/json" },
      body: JSON.stringify({ source: "network_collector", code }),
      signal: AbortSignal.timeout(8_000),
    });
    if (!response.ok) throw new Error("Cyberbull rejected a network signal.");
    accepted += 1;
  }
  return accepted;
}
