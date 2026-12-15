# Cyberbull

Cyberbull is an early defensive operations prototype. It provides a dashboard, a small Node.js JSON API, and simulated policy events for model guardrails, repository integrity, mail abuse signals, network services, data services, and endpoints.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https%3A%2F%2Fgithub.com%2Fhironbiswas57-droid%2Fcyberbull)

## Run locally

Requires Node.js 20 or later. From this directory:

    npm run dev

Open http://localhost:3000. Local demo controls work without a token. State is held in memory and resets when the process restarts.

## Render deployment

The Render Blueprint creates a Node web service and serves the dashboard and API together. The service binds to Render's PORT and provides /healthz. The deploy button can create the service from this repository. The Blueprint requests a CYBERBULL_ADMIN_TOKEN secret; set a long random value in Render before using deployed controls. POST actions require that token in the X-Cyberbull-Token header. The browser keeps it only in page memory for the current session. If the token is unset, deployed changes fail closed.

The service is configured with automatic deploys off. After pushing changes, deploy the latest commit from the Render Dashboard.

## What the prototype does and does not do

The UI demonstrates simulated prompt injection, guardrail policy drift, phishing bursts, unsafe response regression, and unusual key access signals. It records in-memory sample events, lets an operator acknowledge them, toggles example policy controls, and rotates a demo key label.

It does not inspect or protect a real AI model, code repository, mailbox, network, encryption key, or device. It does not send alerts or connect to external APIs. It is not a security product and provides no proof of protection. Production use would require real authenticated telemetry, identity and authorization design, durable audit storage, threat validation, and security review. Never use the demo key label as cryptographic material.

The API limits request bodies, rate-limits write actions, checks the operator token using a constant-time comparison, and applies browser security headers. These starter safeguards are not a substitute for a production security assessment.

## Integration ZIP catalogue

Add reviewed ZIP packages under integration-zips/frontend/, backend/, protocols/, or other/. The build copies the committed packages into the public site at /integrations/ and creates a JSON catalogue. Adding a ZIP does not automatically integrate its contents into the app; inspect and implement approved code changes explicitly.

The repository and deployed site are public. Do not add API keys, credentials, private collaborator files, personal data, or other confidential material to Git or ZIPs. No media API keys are included. Put future provider credentials in server-side environment variables and call providers only from a reviewed backend integration.

## Windows SMB exchange

The repository also contains an optional Windows SMB send/receive workflow. See docs/windows-smb-setup.md. SMB exchange is separate from the hosted dashboard; collaborators should review received files and use Git commits for project history.
