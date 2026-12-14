# 8. Your own server on a VPS

Your own BrainsResult server for your team, on a VPS you rent (e.g. DigitalOcean). BrainsResult installs everything itself: an encrypted MySQL database, file storage, a firewall, protection against password guessing, encrypted nightly backups and automatic security updates. You don't type server commands.

[Versi Indonesia](08-server.md)

## What you need

- A new, empty VPS: **Ubuntu 26.04 LTS** (or newer), x86-64, **1 GB** memory or more (± US$6 / month at DigitalOcean). Enough for about 10 people.
- BrainsResult on Windows (latest version).
- A **Team license** to share it (a 14-day trial is available): see [Lisensi untuk server](06-kantor.md#lisensi-untuk-server).

## Setting it up from the app (± 15 minutes)

1. *Manage workspaces* → *Connections* → **Set up a server…**. Click **Copy** in the SSH key box.
2. At DigitalOcean: **Create → Droplets**, choose **Ubuntu 26.04 LTS**, *Basic* **1 GB**, the nearest region. Under *Authentication* choose **SSH Key → New SSH Key**, paste the key, then **Create Droplet**. Wait until it runs and copy its **IP address**.
   Other providers work too: create an Ubuntu 26.04 server with that SSH key. If its SSH user isn't `root`, change it under *Change the SSH user* (that user needs passwordless `sudo`).
3. In BrainsResult: paste the IP address → **Connect**. The app shows the system, the memory and the **server's fingerprint** (`SHA256:…`). To make sure you reached your own server: open the droplet's console (droplet → *Console*), run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` and compare the `SHA256:…` part. It must match exactly.
4. **Install BrainsResult server.** The steps are ticked one by one (5–10 minutes). A new server usually installs its own updates first, so there can be a pause at the start. If the connection drops, BrainsResult reconnects by itself. If the dialog closes, open *Set up a server…* again with the same address: it follows the installation instead of starting over.
5. **Backup key.** Copy the key shown into your password manager. Only this key opens the server's backups, and it is removed from the server once you tick *I saved the backup key somewhere safe*.
6. **Administrator.** BrainsResult removes its key from the server, then opens *Connect to a database server* with the setup code filled in. Enter your name, user name, password and first workspace → **Set up and connect**.
7. *Manage workspaces* → *License*: add the Team license.

## Inviting people

1. *Manage workspaces* → *Users* → add the person → **Invite code**. One code per person, valid once.
2. Send the code privately (not in a group chat).
3. On their computer: *Manage workspaces* → *Connections* → *Connect to a database server* → **With a code** → paste the code, then sign in with their account.

When someone is deactivated or deleted in *Users*, their access to the server is removed too.

## Security already in place

- The database and files only open over an **encrypted** connection, with your server's own certificate. Invite codes carry that certificate's fingerprint, so the app can't be fooled by another server.
- Every computer has its own database account. There is no shared password.
- Passwords guessed repeatedly from the internet get that address blocked for a while (fail2ban).
- Ubuntu security updates install automatically.
- An encrypted backup is made on the server every night.

## Commands on the server (optional)

In the droplet's console, `sudo brainsresult-server <command>`:

| Command | What it does |
|---|---|
| `status` | Health of the server: services, disk, certificate, last backup |
| `allow <ip>` | Only that address (e.g. the office IP) may connect; `allow --any` opens it again. Use it only if the office has a **fixed IP**: with an internet connection whose IP changes (most home and mobile connections), leave it open. The server stays safe without it (encrypted connections, a database account per computer, fail2ban) |
| `backup` | Makes a backup now |
| `restore <file>` | Restores a backup (asks for the backup key). On a new server, the administrator then uses a setup code and signs in with their existing account; everyone else gets a new *Invite code* |
| `code` | A new setup code for the first administrator (24 hours, once) |
| `update` | Installs the newest server version (signature checked, backup made first). Since Server 0.9.2 |
| `harden-ssh` | SSH accepts keys only, no passwords; `harden-ssh --undo` turns it back. Run it only once your SSH key is in place. Since Server 0.9.2 |

## Installing from the command line (fallback)

If you can't use the app: in the new server's console, run the line from the latest server release ([Releases](https://github.com/steven89smbrain/brainsresult-releases/releases), release *Server x.y.z*). The line checks the installer's fingerprint before running it, and the installer checks the package's signature:

```
curl -fsSLo br.sh https://github.com/steven89smbrain/brainsresult-releases/releases/download/server-v0.9.2/install.sh && echo "8a57e0dcb6d8d99c5bc382b1abbf2e653bc8094f15f607afa90c9139a92d09a8  br.sh" | sha256sum -c - && sudo bash br.sh
```

At the end, the installer prints a **setup code** (`brs1-…`). In BrainsResult: *Connect to a database server* → **With a code** → paste it. Backup key: `sudo brainsresult-server backup-key`, save it, then `sudo brainsresult-server backup-key --saved`.

## Notes

- Use a VPS just for BrainsResult. The installer refuses a server that already runs another database or web server.
- You pay the VPS provider for the VPS, not BrainsResult.
- A problem? [Open an issue](https://github.com/steven89smbrain/brainsresult-releases/issues/new/choose) and attach `~/.brainsresult-setup/install.log` from the server (no passwords).
