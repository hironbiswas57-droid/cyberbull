# Cyberbull architecture and rollout

## Target architecture

```mermaid
flowchart LR
  Owner[Owner / operator] --> UI[TypeScript dashboard\nRender static CDN]
  UI -->|HTTPS + operator bearer token| API[Cyberbull API]
  WD[Windows Defender local reporter] -->|summary + connector token| API
  SDK[AI application SDK] -->|approved risk signals + connector token| API
  ZEEK[Owner-operated Zeek log summarizer] -->|fixed metadata signal codes| API
  AND[Android companion\nproposed] -. authorized summaries .-> API
  IOS[iOS posture / MDM\nproposed] -. posture only .-> API
  GIT[Git provider app\nproposed] -. scoped webhooks .-> API
  MAIL[Mail provider\nproposed] -. metadata / verdicts .-> API
  NET[Owner-managed network collector\nproposed] -. metadata only .-> API
  API --> V[Schema validation\nsize + rate limits]
  V --> P[Policy evaluation\nreview queue; no auto action by default]
  P --> DB[(PostgreSQL or local JSONL)]
  P --> AUD[Append-only event history]
  P -. future opt-in .-> NOTIFY[Notification adapter]
```

Solid arrows are implemented paths. Dotted paths are future integrations. The current public Render static site has no backend URL configured and therefore stays in simulated mode. The local full-stack mode runs the API and dashboard on the same origin.

## Implemented now

- TypeScript dashboard with simulated threat and policy events.
- Node.js API with operator-only state and acknowledgement endpoints and a separate connector-only ingestion endpoint.
- Authenticated WebSocket state stream for operators. It sends normalized events only; HTTP state remains authoritative and the dashboard falls back to polling.
- Input allowlist, an 8 KB JSON body cap, an in-process rate limit, exact-origin CORS when configured, constant-time token comparison, HTTPS enforcement in the provided SDK/reporter, and security response headers.
- Local JSON Lines event storage for development. Optional PostgreSQL event storage uses parameterized SQL and creates its table at startup.
- TypeScript AI signal helper that submits only a fixed signal code; the API derives category, severity, and summary.
- Windows PowerShell reporter that asks Microsoft Defender to run a quick scan locally and submits a count/status summary. It does not upload file contents, names, or paths.
- Independent TypeScript adapter that analyzes owner-selected Zeek `conn.log` JSON windows locally and emits only volume/failure signal codes. It does not start packet capture or transmit rows, addresses, ports, or service names.

The backend does not execute policy actions, inspect raw prompts or emails, call media APIs, rotate real keys, or scan Android/iOS devices. The policy switches and key label on the dashboard remain demo controls.

## Phases

| Phase | Scope | Data path | Exit criteria | Cost and limits |
|---|---|---|---|---|
| 0. Dashboard prototype | Current public static site, demo-only interactions | Browser memory | Demo and live-data labels are distinct | Render static hosting is free; bandwidth and build allowances apply. |
| 1. Local full-stack MVP | API, local JSONL, operator review, Windows Defender reporter, AI SDK | Same-origin local dashboard → API → local event file | Authenticated ingest and review work; no raw content accepted | No hosted cost. Local event file needs owner-managed backup and access control. |
| 2. Hosted pilot | Separate API service, HTTPS, PostgreSQL, exact CORS origin, random independent tokens | Connectors → API → DB; dashboard → API | Health, DB backup/retention, secret rotation, access review, and recovery documented | Render static site is free. A free web service can sleep/restart and has ephemeral local storage. A free Render Postgres database is temporary (published docs have stated 30-day expiry); confirm current terms before use. No paid plan is configured. |
| 3. One additional connector | Choose Android file scan OR iOS MDM posture OR one provider integration | One owner-authorized connector at a time | Permission, uninstall/revoke, data-minimization, and failure tests pass | Provider quotas and commercial terms vary; review before selecting. |
| 4. Policy enforcement | Explicitly approved reversible response for one narrow event type | Evaluator → approval gate → action adapter → audit | Dry-run evidence, rollback, owner approval, audit, and incident plan exist | May require paid durable storage, monitoring, or provider plans. |

Free services are prototype infrastructure, not an availability or retention guarantee. Keep a spend limit/no-upgrade policy in the hosting account. Do not rely on a free database for long-term security records.

## Connector permissions and data boundaries

| Connector | Authorization and permissions | Data sent | Deliberately excluded | Failure and removal |
|---|---|---|---|---|
| Windows Defender (implemented reporter) | Owner runs the PowerShell script on their Windows PC. Defender must be enabled; scan may require elevated local rights. API connector token is supplied through the current process environment. | Scan completion confirmation and count of recent Defender detection records, severity, timestamp generated by API | File contents, file names, paths, credentials, process memory | If Defender/API is unavailable, script fails visibly. Stop running the script and revoke/replace the ingest token. Removing the script removes the integration. |
| Android (proposed) | Install a signed app from an owner-approved distribution path. Ask only for user-selected file access and documented posture permissions. | Selected-file scan result summary, app/device posture signals available to that app | Other apps’ private storage, unrestricted filesystem, credentials | Unsupported permission or OS policy is reported as unavailable. Uninstall app and revoke its connector token. |
| iOS / MDM (proposed) | Owner-authorized MDM enrollment or supported device posture integration. A regular app cannot inspect other apps’ private data. | Compliance/posture result supplied by the authorized management provider | Other apps’ private files, arbitrary device scanning, message contents | Provider outage yields “unknown/stale,” never a clean bill of health. Remove MDM enrollment or app and revoke credentials. |
| AI agent SDK (implemented minimal helper) | AI application owner installs the helper and creates a connector token. | Allowlisted signal code only; the server derives category, severity, and summary | Raw prompts, completions, tool arguments, secrets, user identifiers, source code | Timeouts/errors are returned to caller; caller should queue/retry with a bounded policy. Remove helper and rotate/revoke token. |
| Git provider app (proposed) | Install an owner-approved GitHub App with read-only repository metadata/check permissions for selected repositories. | Repository identifier alias, commit/check outcome, policy version digest | Source contents, write/admin permissions, deploy secrets | Webhook signature and replay checks required. Uninstall app and revoke webhook secret. |
| Email provider (proposed) | Use provider OAuth with the narrowest event/metadata scope the provider offers; owner consent required. | Rate, sender-domain reputation verdict, message-ID hash, delivery metadata | Message body, attachments, contacts, mailbox credentials | Quota/permission errors become connector health events. Revoke OAuth grant and remove webhook. |
| Zeek connection-log adapter (implemented, optional) | Owner separately installs and configures Zeek on a network they administer; an application supplies bounded `conn.log` JSON windows to the Cyberbull adapter. | Fixed network volume or failed-connection signal code | Packet payloads, addresses, ports, service labels, raw Zeek rows, credentials | Invalid lines are skipped; empty input does not imply healthy telemetry. Stop the caller and rotate/revoke the connector token. |
| Other network collector (proposed) | Install only on a network the owner administers; read-only flow/DNS metadata collection by default. | Aggregated counts or an owner-derived reputation verdict | TLS decryption, packet payloads, credentials, networks outside owner control | Collector heartbeat marks data stale; stop service and revoke its token. SMB is never exposed publicly. |

All connector tokens are separate from the operator token. They should be random, scoped, revocable, stored only in environment/secret storage, and rotated after exposure. The currently implemented MVP uses one ingest token shared by configured connectors; production rollout should replace it with per-connector credentials and server-side hashes before onboarding multiple owners.

## Event schema and API

`POST /api/v1/events/ingest` accepts JSON fields `source`, `code`, and an optional integer `count`. The server allowlists valid source/code pairs and derives category, severity, and summary from the code. Raw summaries, prompts, message bodies, file paths, hostnames, and credentials are not part of the API schema. The server assigns the event ID and timestamp.

Allowed source values: `windows_defender`, `android_file_scan`, `ios_posture`, `ai_agent_sdk`, `git_provider`, `email_provider`, and `network_collector`.

The Zeek adapter can submit `network_connection_volume_spike` or `network_failed_connection_burst`. These indicate a coarse threshold crossing, not an attack verdict or model attribution.

Allowed categories: `device_scan`, `device_posture`, `guardrail`, `agent_behavior`, `phishing_signal`, `malware_signal`, `repository_integrity`, and `network_signal`.

- `GET /healthz`: liveness and storage readiness; public.
- `GET /api/v1/operator/check`: verify an operator bearer token.
- `GET /api/v1/state`: authenticated event list and summary.
- `POST /api/v1/events/ingest`: connector token required.
- `POST /api/v1/events/{id}/acknowledge`: operator token required; records review status.
- `GET /api/v1/audit`: operator token required; reads ingestion and acknowledgement audit records.
- `WS /api/v1/stream`: operator token in the first message; production requires the exact configured origin. The stream is read-only.

Tokens use `Authorization: Bearer …`. Browser code stores the operator token in memory only. Do not log authorization headers or request bodies. Event and audit retention is currently indefinite in local storage/PostgreSQL; set a deletion/retention job and document the retention window before collecting real telemetry. PostgreSQL stores audit actions separately from mutable event review state.

## Threat model

| Threat | Controls in this MVP | Remaining work |
|---|---|---|
| Compromised connector | Separate ingest token; narrow event schema; body cap; rate limit | Per-connector tokens, quotas, revocation UI, signed requests/replay protection |
| Forged events | Bearer-token requirement and TLS for remote connectors; operator auth for event stream | Per-connector credentials, HMAC signatures with timestamp/nonce, provider webhook signature verification |
| Leaked credentials | No tokens in frontend bundle; environment variables; no request-body logging | Secret manager, per-connector hash storage, rotation/revocation audit, leak detection |
| Prompt injection | Category/summary event record; no raw prompt accepted | Instrument each AI app’s trust boundaries; evaluate retrieved content and tool calls; defense-in-depth tests |
| Phishing | Connector can send a summarized signal | Provider integration and calibrated benign test corpus; false-positive workflow |
| Malware | Windows Defender executes the local scan; only summary reaches API | Signed agent release/update channel; Android selected-file scanner; MDM posture path for iOS |
| Noisy alerts | Severity and operator acknowledgement | Deduplication, suppression windows, calibration and escalation rules |
| Malicious ZIP | Bundles are public inputs, not auto-executed; review before integration | Archive scanning, provenance/signature checks, SBOM and isolated build pipeline |
| Backend outage | Local reporter errors; dashboard remains usable in demo mode | Connector-side bounded queue, health alerts, backup/restore and recovery drills |
| Slow or unauthenticated WebSocket clients | One-kilobyte frame cap, five-second auth deadline, 50-client cap, one-megabyte queued-output close, no client commands | Per-user sessions and operational monitoring before multi-owner use |
| Public dashboard exposure | Dashboard displays generic demo data; API state requires operator token | Add login/OIDC and per-user RBAC before sharing live data; protect logs and origin config |

## Capability boundary

| Capability | Works today | Proposed next | OS/platform limit or extra requirement |
|---|---|---|---|
| Windows malware check | Local Defender quick-scan reporter sends a summary to API | Signed background companion and scan history | Defender availability and local permission; API needs HTTPS, tokens, and database for hosted retention |
| Android | Event schema only | User-selected-file scan and posture signals | Android sandbox prevents a normal app from scanning other apps’ private data |
| iOS | Event schema only | MDM/posture integration | Regular iOS app cannot provide a general antivirus scan of other apps’ private files |
| Guardrail breakage | AI SDK can submit an owner-generated guardrail signal | Framework adapters, policy-version tracking, test evaluation | Requires instrumentation in the app; detection is probabilistic and can miss attacks |
| Agent behavior | AI SDK can submit a short behavior signal | Tool-call baseline and anomaly scoring | Needs approved agent telemetry; avoid collecting raw tool payloads |
| AI-assisted phishing/malware | Generic categories accepted by API | Provider/endpoint/repository/network adapters and benign simulations | “WormGPT-style” describes a threat class, not a reliably attributable model identity |
| Network telemetry | Optional Zeek `conn.log` summary adapter and authenticated WebSocket event stream | Owner-authorized sensor integrations, calibrated baselines, benign simulations | No packet capture or decryption in Cyberbull; results require Zeek separately installed on an authorized network |
| Automated containment | Not implemented | Narrow, reversible, opt-in action adapter with explicit approval and rollback | Requires separate integrations and policy review; never infer authorization from an alert |
| Media API | Placeholder only | Provider-specific server adapter after free-tier review | No key can be safely embedded in a static site |

