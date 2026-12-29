export type CyberbullSignalCode =
  | "prompt_injection_signal"
  | "guardrail_policy_drift"
  | "agent_tool_anomaly";

export interface CyberbullSignal {
  code: CyberbullSignalCode;
}

/** Sends an allowlisted signal code. Raw prompts, tool arguments, mail, source, or paths cannot be sent. */
export async function reportCyberbullSignal(
  apiBase: string,
  connectorToken: string,
  signal: CyberbullSignal,
): Promise<{ accepted: true; id: string; occurredAt: string }> {
  let endpoint: URL;
  try { endpoint = new URL(apiBase); }
  catch { throw new Error("Cyberbull API URL is invalid."); }
  const localLoopback = endpoint.protocol === "http:" && ["localhost", "127.0.0.1", "::1"].includes(endpoint.hostname);
  if (endpoint.protocol !== "https:" && !localLoopback) {
    throw new Error("Cyberbull API must use HTTPS (localhost is allowed for development).");
  }
  const response = await fetch(new URL("/api/v1/events/ingest", endpoint.origin), {
    method: "POST",
    headers: { "Authorization": "Bearer " + connectorToken, "Content-Type": "application/json" },
    body: JSON.stringify({ source: "ai_agent_sdk", code: signal.code }),
    signal: AbortSignal.timeout(8_000),
  });
  const result = await response.json() as { accepted?: boolean; id?: string; occurredAt?: string; error?: string };
  if (!response.ok || !result.accepted || !result.id || !result.occurredAt) {
    throw new Error(result.error || "Cyberbull rejected the signal.");
  }
  return { accepted: true, id: result.id, occurredAt: result.occurredAt };
}
