# Configure Windows SMB exchange

This guide configures a named, authenticated SMB share on each computer. Complete the steps on both PCs, using a different local folder and Windows account for each person. The share must be reachable on a trusted network (for example, the same trusted home or office LAN, or a VPN). Do not expose SMB directly to the public internet.

## Remote collaborators

The **Network** item in File Explorer is a device discovery view; it is not a remote access service. Windows' normal file sharing is intended for a LAN. For a collaborator in another location, first connect both PCs to the same organization-approved VPN/private network. Then use the host's UNC share path (`\\PC-NAME\CyberbullExchange$\...`) directly, even if the remote PC does not appear under File Explorer's **Network** list. Do not forward TCP port 445 on either router or connect SMB directly to the public internet. If you do not already have an approved VPN, use an organization-approved remote file sharing service instead of exposing the share.

The send/receive scripts work with a reachable UNC path, including one made reachable by VPN. They make a batch when run; they do not run continuously or connect the VPN. For a simple remote push, keep the share and VPN connection available, then run the sender script when ready. Scheduled or on-change sending can be added after both share paths and the VPN are established, but should remain opt-in and should stage batches for review rather than modifying the other PC's project folder.

## 1. Create an exchange folder

On each PC, create a folder such as `C:\CyberbullExchange` with these subfolders:

```text
C:\CyberbullExchange\Incoming\ALICE
C:\CyberbullExchange\Incoming\BOB
```

Each person should write batches under their own named subfolder. For example, ALICE sends to `Incoming\ALICE` on the collaborator's PC; the collaborator sends to `Incoming\BOB` on ALICE's PC.

## 2. Share only this folder

In File Explorer, open the folder's **Properties → Sharing → Advanced Sharing** and share it as `CyberbullExchange$` (the trailing `$` hides it from casual browse listings; it does not provide access control). In **Permissions**, remove broad entries such as `Everyone` and grant access only to the collaborator's named Windows account. Keep the host's own account available for administration. Set only the access needed; avoid granting Full Control to the collaborator unless it is required.

In the folder's **Security** tab, check the NTFS permissions too. Share permissions and NTFS permissions both apply; the effective access is the more restrictive combination. Limit access to the intended users and the exchange folder. Do not share the entire drive, profile, or project root.

Windows file sharing is designed for authenticated Windows accounts. Do not enable guest/anonymous access, disable password-protected sharing, enable SMB 1.0, or weaken signing/encryption policy. Keep Windows Defender Firewall enabled. If Windows asks to allow file sharing, restrict it to the Private network profile and the expected local network. Do not allow it on Public networks.

If the collaborators use separate local accounts, provide the collaborator's account name to the host and let Windows handle authentication. Never put a password in a script, command line, repository, or chat. If the Windows edition/account setup cannot grant the collaborator access, stop and ask the device administrator to configure an approved account; do not work around the access control.

## 3. Confirm each share path

Find the host PC name in **Settings → System → About → Device name**. The share path will look like:

```text
\\PC-NAME\CyberbullExchange$\Incoming\SENDER
```

Each user should test access to the other computer's share from File Explorer using its UNC path. If access fails, check that both computers are on the trusted network, the host is awake, Windows Firewall permits File and Printer Sharing on the Private profile, and the account has both share and NTFS permission. Do not turn off the firewall or enable insecure SMB modes to make the test pass.

## 4. Send and receive batches

On the sending PC, run `scripts\Send-Cyberbull.ps1` with the project directory and the other PC's `Incoming` UNC path, plus a short sender label such as `-Sender ALICE`. The script creates `Incoming\ALICE\<timestamp-and-id>`, skips `.git` and common credential/private-key patterns, and prints the exact resulting path. Give that path to the recipient through the agreed channel.

On the receiving PC, run `scripts\Receive-Cyberbull.ps1` with the sender's exact batch path and a local destination such as `<project>\Incoming`. It copies the batch into a new local folder and refuses to overwrite an existing destination. Review the received files before applying them. Use `git status` and `git diff` to inspect project changes, then commit through Git.

Keep the original batches until both people confirm the changes were received and reviewed. Clean them up later using File Explorer after confirming they are no longer needed.

## Security and operating limits

- SMB traffic stays on the configured network/VPN; these scripts do not create shares, change firewall rules, alter account permissions, or modify Windows security settings.
- Use current Windows updates and a trusted network. SMB share names ending in `$` are hidden from casual browsing but are not secret.
- The scripts copy files, not Git history, and do not synchronize deletions. Git remains the way to merge and preserve project history.
- Avoid sending `.env` files, credentials, tokens, private keys, personal data, or other secrets. Review each batch before transfer.
- This workflow does not provide end-to-end encryption beyond SMB's negotiated protections. If the network is not trusted, use an organization-approved VPN or secure file service rather than exposing SMB to the internet.
