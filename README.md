# Cyberbull

Cyberbull is a staged security-operations prototype. The current dashboard uses simulated events by default. The local full-stack mode adds an authenticated event API, a local event log or optional PostgreSQL storage, a minimal AI signal SDK, and a Windows Defender quick-scan summary reporter.

Live static dashboard: https://cyberbull-defense-console.onrender.com
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https%3A%2F%2Fgithub.com%2Fhironbiswas57-droid%2Fcyberbull)

The TypeScript landing page uses an original, reduced-motion-aware Three.js network background. The source asset references are catalogued in [UI reference assets](docs/ui-reference-assets.md); the supplied template screenshots and GIFs are not redistributed in the public site.

## Run the full stack locally

Requires Node.js 20 or later. From this directory:

    npm ci
    npm run dev

Open http://localhost:3000. The dev command builds the TypeScript frontend with a same-origin API setting, then starts the Node API. Local event summaries are stored in data/events.jsonl. The folder is ignored by Git. The local dev server accepts operator and connector requests without tokens and binds to loopback only.

To try the API in production-like mode, set separate random values for CYBERBULL_ADMIN_TOKEN and CYBERBULL_INGEST_TOKEN, set NODE_ENV=production, and configure DATABASE_URL. Run npm run token:generate twice, once for each token; keep both outputs out of chat, Git, and logs. Production live ingestion is disabled when PostgreSQL is not configured.

## API and connector setup

- Operator dashboard reads: GET /api/v1/state (operator bearer token)
- Operator acknowledgement: POST /api/v1/events/{id}/acknowledge (operator bearer token)
- Connector ingest: POST /api/v1/events/ingest (connector bearer token)
- Audit records: GET /api/v1/audit (operator bearer token)
- Live normalized state: WebSocket `/api/v1/stream` (operator token sent as the first message, never in the URL)
- Health: GET /healthz

The backend accepts allowlisted signal codes, not arbitrary event summaries. It stores a generic server-generated description and numeric scan count where applicable. It does not accept message bodies, raw prompts, source code, file paths, hostnames, or credentials. See [architecture and rollout](docs/architecture.md) for the schema, permission limits, rollout, and threat model.

The Windows connector is [Invoke-CyberbullDefenderQuickScan.ps1](connectors/windows/Invoke-CyberbullDefenderQuickScan.ps1). It starts a local Microsoft Defender quick scan and sends only completion/detection counts. Set CYBERBULL_API_URL and CYBERBULL_INGEST_TOKEN in the current PowerShell process, then run the script. Do not bypass PowerShell execution policy; follow your organization’s signed-script rules. Android and iOS connectors are not implemented: Android would be limited to owner-selected files and supported posture signals; iOS requires posture or authorized MDM data.

AI applications can use the TypeScript helper at [connectors/ai-sdk.ts](connectors/ai-sdk.ts). It sends one allowlisted signal code and requires HTTPS for remote APIs. Keep its connector token only in the server-side AI application.

An owner-authorized Zeek deployment can use the independent [Zeek connection-log adapter](connectors/zeek-telemetry.ts) with a bounded window of `conn.log` JSON lines. It sends only volume/failure signal codes; it does not capture packets or transmit addresses, ports, or log rows. See [network telemetry notes](docs/network-telemetry.md) for thresholds, limits, and the source-code review boundary.

## Render deployment

The Render Blueprint describes a static dashboard, a separate free Node API, and a free PostgreSQL database. The static site remains demo-only until that Blueprint is applied and the API is configured. The public API URL in the static build is not a secret; operator and connector tokens remain server-side and are entered or provisioned separately.

Free is not durable: Render’s free web service can sleep/restart, its local filesystem is ephemeral, and Render’s free PostgreSQL offering has a limited lifetime (published docs have stated 30 days). Confirm current plan terms before deploying. This configuration selects only free plans. Do not use the free database for long-term security records. If you need durable production logs, select an appropriate database plan deliberately and review its cost before enabling it. No paid resource has been provisioned by this repository update.

## Media API placeholder

The dashboard includes a provider placeholder only. No provider, endpoint, call, or key is configured. Confirm a provider’s current free tier before integration. Static frontend variables are public; keep any credential in a backend adapter environment variable. This repo does not select or call a paid media API.

## Public repository and ZIPs

The repository and Render site are public. Never commit credentials, personal data, private collaborator files, or secret-bearing ZIPs. Packages under integration-zips/ are published as downloads and are not automatically unpacked or executed. Inspect and integrate their contents through reviewed code changes.

## Windows SMB exchange

The repository also contains an optional Windows SMB send/receive workflow. See [Windows SMB setup](docs/windows-smb-setup.md). SMB stays on the owner-controlled network; remote collaborators use HTTPS or Git rather than exposing SMB publicly.
