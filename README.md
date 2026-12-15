# Cyberbull

Cyberbull is a defensive operations prototype with a TypeScript dashboard and simulated model, code, mail, network, and device signals. The UI uses a calm navy, green, and warm-neutral palette. All detections and control changes are demonstrations.

Live demo: https://cyberbull-defense-console.onrender.com

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https%3A%2F%2Fgithub.com%2Fhironbiswas57-droid%2Fcyberbull)

## Run locally

Requires Node.js 20 or later. In this directory, run:

    npm ci
    npm run build

The built static dashboard is in dist/. For a local Node demo server, run npm start after building. The browser interactions use local in-memory demo data; refreshing the page resets them. A small optional JSON API starter remains in server.mjs, but the static dashboard does not call it.

## Render static site

The Render Blueprint creates a static site and publishes dist/. Render static sites are free to deploy and served through a CDN. The Blueprint enables deployment from commits on main. This site does not use a paid web-service instance or a backend service.

Static sites have monthly included bandwidth and build-pipeline allowances. Check Render's current workspace usage and limits; exceeding allowances can affect service availability or incur usage charges depending on workspace billing settings. No paid service is configured here.

The dashboard is static and public. It has no authenticated operator sessions, persistent storage, or server-side actions. Its buttons change browser-local simulation data only. The site does not connect to or protect a real model, repository, mailbox, network, encryption key, or device. It does not send alerts. Do not treat the demo as proof of protection.

## Media API placeholder

The interface includes a provider-agnostic media API placeholder, with no provider selected, endpoint, API call, or key configured. Before adding a provider, confirm its current free tier, terms, and limits. A static frontend cannot safely hold API credentials: any key shipped to the browser is public. A real integration needs a separately deployed server-side adapter. No paid provider is selected or called by this project.

## Integration ZIP catalogue

Add reviewed ZIP packages under integration-zips/frontend/, backend/, protocols/, or other/. The build copies committed packages into dist/integrations/ and generates a JSON catalogue. Adding a ZIP does not automatically integrate its contents into the app; inspect and implement reviewed code changes explicitly.

This repository and deployed site are public. Do not add API keys, credentials, private collaborator files, personal data, or confidential material to Git or ZIPs.

## Windows SMB exchange

The repository also contains an optional Windows SMB send/receive workflow. See docs/windows-smb-setup.md. Review files received through SMB and use Git commits for project history.
