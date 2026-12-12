# Cyberbull

Cyberbull is the local Git repository for the project. Git remains the record of code history and reviewed changes. This repository also includes a Windows SMB file exchange workflow for transferring working files between two computers.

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
