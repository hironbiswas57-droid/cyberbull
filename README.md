# Cyberbull

Cyberbull is the local Git repository for the project. Git remains the record of code history and reviewed changes. This repository also includes a Windows SMB file exchange workflow for transferring working files between two computers.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https%3A%2F%2Fgithub.com%2Fhironbiswas57-droid%2Fcyberbull)

The Render Blueprint builds a static integration-bundle catalogue from `integration-zips/`. Each deployment includes all ZIPs committed in that folder. The site is public: only add files intended for public download. Render's Deploy button can use a private GitHub repository when Render's GitHub App has access to it.

## Integration ZIPs and Git-based sync

Put reviewed packages in `integration-zips/frontend/`, `integration-zips/backend/`, `integration-zips/protocols/`, or `integration-zips/other/`. Commit and push them to GitHub; the next Render deployment copies the current ZIPs into the site's download catalogue. This is the non-SMB transfer path. It does not automatically merge code inside an archive into the application: inspect and integrate package contents in a code change before treating them as working site features.

To send a bundle without SMB: add its ZIP under `integration-zips/`, commit and push it, then trigger a Render deploy. The build scans all subfolders, copies the committed ZIPs into the site, and updates the catalogue. With `autoDeployTrigger: off`, a push alone does not update an already-created Render site; deploy the latest commit from the Render Dashboard. A new site created from the Deploy button builds the repository revision selected in Render.

The catalogue site is static and public. GitHub repository permissions do not protect files after they are deployed. Do not place private collaborator files, API keys, credentials, or personal data in these archives. If the site must be collaborator-only, add an authenticated service or access gateway before deploying private files.

## Media API credentials

There are no media API integrations or keys in this repository. Never put API keys in the static site, a ZIP, or a client-side build variable; visitors can retrieve those values. A provider-specific backend must call media APIs using credentials configured as server-side Render environment variables. The providers and required features have not yet been specified, so the current static catalogue does not call media APIs.

## File exchange model

- Each collaborator works in a separate local clone and commits/pushes through Git as usual.
- Each computer can host an authenticated Windows file share named `CyberbullExchange`.
- The send script copies a dated batch into the other computer's `Incoming` area. It never writes into the recipient's project working tree.
- The receive script copies a selected batch into a local `Incoming` folder. Review the files, move the intended changes into the project, then use Git to inspect and commit them.
- Batches are kept separate so simultaneous edits do not silently overwrite one another. Agree on a batch before applying changes.

This is a deliberate send/receive workflow, not a live mirror. A live two-way mirror can overwrite concurrent edits and should only be introduced with an agreed conflict-resolution policy.

## Quick use

After Windows SMB sharing has been configured on both PCs (see [Windows SMB setup](docs/windows-smb-setup.md)):

```powershell
.\scripts\Send-Cyberbull.ps1 -SourcePath 'C:\path\to\Cyberbull' -RemoteInbox '\\BOB-PC\CyberbullExchange$\Incoming' -Sender ALICE
```

On the receiving PC:

```powershell
.\scripts\Receive-Cyberbull.ps1 -RemoteBatch '\\ALICE-PC\CyberbullExchange$\Incoming\ALICE\<printed-batch-id>' -DestinationRoot 'C:\path\to\Cyberbull\Incoming'
```

The sender prints the exact batch path. Replace example computer, account, and folder names with the values configured on your computers. Each user sends to the other user's share. Do not put passwords in these commands or in the repository; Windows should request/use the signed-in user's authorized credentials.

The scripts exclude Git metadata and common private key/secret file patterns. Review the batch before sending; exclusions are a safeguard, not a complete secret scanner.

## Git

This is a local repository. Add a Git remote only when the collaborators choose a Git hosting service or a separately configured bare Git remote. Do not use a shared working tree or copy the `.git` directory through SMB.
