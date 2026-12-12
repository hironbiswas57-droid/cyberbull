# Integration ZIP staging area

Add reviewed ZIP packages under one of these directories:

```text
integration-zips/
  frontend/
  backend/
  protocols/
  other/
```

The Render build scans these directories recursively, copies every `.zip` into the static site's `/integrations/` directory, and generates a catalogue for downloading them. A new deployment uses the ZIPs committed at that revision.

Before committing a ZIP, inspect its contents. Do not include `.env` files, API keys, passwords, access tokens, private keys, personal data, or files the collaborators have not agreed to make public. The deployed static site is publicly readable even when source-control access is restricted.

ZIP files are treated as integration inputs, not trusted executable code. Adding a package does not automatically unpack or merge it into the application. Review and integrate its contents explicitly, then commit the resulting code changes.
