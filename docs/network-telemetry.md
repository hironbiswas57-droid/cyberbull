# Cyberbull network telemetry adapter

## What was reviewed

The supplied folder contains Zeek cluster WebSocket sources and Wireshark capture utilities. The Wireshark C files identify themselves as `GPL-2.0-or-later`. The Zeek files refer to a `COPYING` file that was not present in the supplied folder, so the exact Zeek license text was not available here. Cyberbull does not copy, bundle, or modify those files. This feature was implemented independently from the observed behavior and from Cyberbull's own event API.

Patterns worth carrying forward at the design level:

- Make readiness explicit before accepting work, and handle close/error states deliberately.
- Bound message sizes, queue growth, and concurrent clients so a slow consumer cannot exhaust the service.
- Keep capture privileges and other sensitive local work outside the central dashboard process.
- Let an owner choose a bounded capture/logging window and limit retained data.

Cyberbull applies those ideas as an authenticated, read-only event stream and a local Zeek JSON log summarizer. It does not use Zeek's broker protocol or Wireshark capture implementation.

## Cyberbull WebSocket event stream

`GET /api/v1/stream` upgrades to WebSocket. In production, the request origin must exactly match `CYBERBULL_ALLOWED_ORIGIN`. The browser sends its operator token in the first WebSocket message, not in the URL. After authentication, the server sends an initial normalized state and pushes updated event state after ingestion or acknowledgement.

Controls include:

- WebSocket frame input capped at 1 KB, compression disabled, and a five-second authentication deadline.
- Maximum 50 clients per process.
- Clients may authenticate only; other client messages close the read-only connection.
- Slow clients above 1 MB of queued output are closed and can recover through ordinary authenticated HTTP refresh.
- Production origin check, TLS through the hosting HTTPS/WSS endpoint, and admin-token verification.

The event stream carries the same normalized event fields as `/api/v1/state`. It never relays packets, prompts, email bodies, file contents, raw addresses, or tool arguments. HTTP state remains the source of truth; the frontend falls back to polling if the stream is unavailable.

## Zeek connection-log summary

`connectors/zeek-telemetry.ts` accepts owner-selected Zeek `conn.log` JSON lines from a bounded time window. The adapter reads the protocol, service label, and connection state to calculate local aggregate counts. It ignores address and port fields. It reports one or two fixed codes when caller-selected thresholds are crossed:

- `network_connection_volume_spike`: the configured count threshold was reached.
- `network_failed_connection_burst`: both the minimum failed/unanswered count and ratio threshold were reached.

It sends only the code through the authenticated Cyberbull HTTPS ingest endpoint. It sends no Zeek row, address, port, timestamp, service label, payload, or count. Empty or invalid input does not imply that the network is safe or that the sensor is down. The owner should choose a window and thresholds suitable for the network; bursts can be normal, while slow or novel activity can be missed.

The adapter does **not** start Zeek, capture packets, invoke `dumpcap`, request raw-socket/admin permissions, decrypt traffic, or read network interfaces. An owner must separately install and authorize Zeek on a network they administer and supply its exported JSON log lines to this adapter. Removing the integration means stopping the calling process and revoking/rotating its Cyberbull ingest token.

## WebSocket dependency

The backend uses the `ws` npm package (MIT license) for its server-side WebSocket protocol implementation. Cyberbull's route, authentication flow, limits, event schema, and connector rules are original Cyberbull code. No GPL Wireshark code is included in this repository.

## Limits and review

These signals are triage indicators, not attack attribution or prevention. A failure burst may result from service outages, planned tests, or other benign causes. The adapter has no destination reputation feed and cannot identify “WormGPT” or another model from traffic. Owner review remains the response path. Use benign, isolated test logs; never execute suspected malware.
