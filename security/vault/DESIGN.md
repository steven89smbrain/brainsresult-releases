# BrainsResult Vault: security design

The Vault keeps passwords, cards, bank details, API keys, server logins, notes and files for a person or a team. It is in **Beta** and has **not been audited by a third party**. This document describes how it works, so that anyone can review it. Please report problems privately (see [SECURITY.md](../../SECURITY.md)).

The cryptographic core is published next to this file: [`crypto.ts`](crypto.ts) and its tests with fixed vectors, [`crypto.test.ts`](crypto.test.ts) (how to run them: [README.md](README.md)). The rest of the application is not public; the parts described below are what a reviewer needs to judge the design.

## 1. Goals and what is protected

**Encrypted on the user's computer before anything is stored:** item contents (titles, user names, passwords, card and account numbers, tokens, notes, URLs), files on items, collection names, item history, every person's private key, collection keys.

**Visible to anyone who can read the database (metadata):** how many items a collection has and their types, when items were created / changed / deleted and by whom, who is a member of which collection with which role, which tasks / projects / clients an item is linked to, the access log of team collections (who opened which item, when), an approximate content size (rounded up to 256 bytes) and the real size of files.

There is no master key, no escrow and no back door. BrainsResult (the developer) never holds data or keys.

## 2. Where data lives

BrainsResult is an Electron desktop app. Data is in a local SQLite database, or in a MySQL database on a server shared by a team (a "connection"). Files are in a folder, S3 or WebDAV storage. **All decryption happens in the app's main process.** The window (renderer, sandboxed, context-isolated) receives item titles for lists and **one secret field per request**; it never receives keys, the master password back, or a whole item at once.

## 3. Threat model

| Attacker / event | Result |
|---|---|
| Stolen laptop (off or locked), leaked database file, backup or storage folder | **Protected.** Only ciphertext. Guessing the master password costs one scrypt (128 MiB) per guess; a minimum strength is enforced |
| Server / database administrator, hosting provider, database dump, **and any colleague on a server connection** (each computer has its own MySQL login, so team members can write the database) | **Contents protected.** They can delete data or put back old rows (availability and rollback are not protected). Moving ciphertext between items, collections, people or key versions is detected (associated data). Collection keys slipped in through the database are refused (section 6). Swapping a *colleague's* public key: section 7 |
| The developer | **Protected.** No keys, no data |
| A team member who still has access | Reads what their role allows (by design) |
| A member who was removed | **Cannot be undone for what they already saw or copied.** The collection gets a new key, everything is re-encrypted, and the person who removed them gets a list of items to change the real passwords for |
| A connection administrator who is not a member of a collection | **Cannot read it.** Can delete it (availability) |
| Malware on the computer **while the vault is open** | **Not protected** (no desktop app can fully prevent this). Exposure is limited by automatic locking |
| Malware while the vault is locked | Protected until the master password is typed again |
| Someone watching or recording the screen | Reduced: secrets hidden until *Show* (hidden again after 20 s), Windows screen capture protection while a Vault page is open |
| Windows clipboard history / cloud clipboard | Reduced: copies are marked to be excluded from history and cloud sync, and cleared after 30 s if unchanged |
| A modified BrainsResult app | Prevented by Electron fuses (ASAR integrity, RunAsNode and NODE_OPTIONS off); installers from unofficial sources are out of scope |

**Assumptions:** Windows and the user's account are not controlled by an attacker while the vault is open; the app is an official build; Node's `crypto` (BoringSSL in Electron) is correct; the master password is reasonably strong.

## 4. Primitives

Only Node's built-in `node:crypto` as shipped in Electron 44 (BoringSSL); no native modules and no extra crypto packages. Electron's BoringSSL has no Argon2 and no ChaCha20-Poly1305, so these are used:

| Purpose | Primitive |
|---|---|
| Master password → key | scrypt, N = 2^17 by default (2^18–2^20 by choice, section 5a), r = 8, p = 1 (128 MiB, about 0.5 s at 2^17), 16-byte salt, password normalized to Unicode NFC |
| Key derivation | HKDF-SHA256, a distinct `info` string per purpose |
| Encryption | AES-256-GCM, random 96-bit nonce per encryption |
| Person keys, sharing | X25519 |
| Fingerprints, file checks, member authorization | SHA-256, HMAC-SHA256 |

scrypt parameters are stored per person and checked on use (N from 2^15 to 2^20, r = 8, p = 1, 16-byte salt; new seals only 2^17 to 2^20), so a tampered database row can neither weaken unlocking nor make it hang. A test checks that the module uses no other algorithm.

## 5. Keys and formats

**Envelope** (every encrypted value): `version (1 byte = 1) ‖ nonce (12) ‖ ciphertext ‖ tag (16)`, base64. The version byte is authenticated. Every envelope carries associated data (AAD) that names what it belongs to: `BRV1|<kind>|…`.

**Master key.** `masterKey = scrypt(password, salt)`. From it, HKDF derives `wrapKey` (`"BRV1 wrap key"`, opens the private key) and `localKey` (`"BRV1 local key"`, data kept on one computer). A wrong password is detected by the GCM tag of the private key. After 5 wrong attempts the app waits 30 seconds; offline guessing is slowed only by scrypt.

**Person keys.** An X25519 key pair per person per connection. The private key (PKCS#8) is sealed with `wrapKey`, AAD `BRV1|private|<installation id>|<user id>`. A copy is sealed with a **recovery code** (128 random bits + a 12-bit check, shown once as `BRV-` and 28 Crockford base32 characters): key `HKDF(code, "BRV1 recovery")`, AAD `BRV1|recovery|<installation id>|<user id>`. Changing the master password re-seals only the private key. Using the recovery code requires a new master password and makes a new recovery code.

**Own public key.** When a person opens their vault, their public key is always **derived from their private key**. If the database holds a different one, it is put back and the person gets a security notification.

**Collection keys.** 32 random bytes with a `key_version`. A personal collection is a collection with one member. For each member the key is wrapped like a sealed box: an ephemeral X25519 pair, `shared = X25519(eph, member)`, `kek = HKDF(shared, salt = eph_pub ‖ member_pub, info = "BRV1 wrap|<collection uid>|<key version>|<user id>")`, stored as `eph_pub ‖ envelope(kek, collectionKey)`.

**Items.** Each item has a random 16-byte `uid` made before encryption, so AAD never depends on database ids. Item key = `HKDF(collectionKey, "BRV1 item|<item uid>")`. Content is JSON, padded to a multiple of 256 bytes (`length (4) ‖ data ‖ zeros`), sealed with AAD `BRV1|item|<collection uid>|<item uid>|<key version>`; history versions add `|<version>`. The last 5 versions are kept. Collection names use `HKDF(collectionKey, "BRV1 name")`, AAD `BRV1|name|<collection uid>|<key version>`.

**Files on items.** Each file has its own random 32-byte key. That key, the file name and type are sealed together with `HKDF(collectionKey, "BRV1 file|<file uid>")`, AAD `BRV1|file|<collection uid>|<item uid>|<file uid>|<key version>`. The content is stored as `"BRVFILE1"` followed by chunks of 1 MiB, each `length (4) ‖ envelope` with AAD `BRV1|chunk|<file uid>|<index>|last` or `…|more`: chunks can't be swapped between files, reordered, dropped or cut off at the end. Stored files are named by their uid. Decrypted copies are written only to a place the user picks in a save dialog; there is no preview and no temporary plain copy.

**Encrypted export (`.brvault`).** scrypt (same parameters, new salt) over a file password that must pass the master-password strength rule, then `HKDF("BRV1 export key")`, AES-256-GCM with AAD `BRV1|export|brvault1`. A plain-text CSV export is only made after the master password is typed again.

## 5a. Key files and key strength (in development, plan 35)

These are in the published core and its tests; the app starts using them in the next version. Vaults without a key file are unchanged byte for byte (the 0.9.5 vectors still pass).

**Key file.** A small text file made by the app (`.brkey`; other files are refused):

```
BrainsResult vault key file
version: 1
id: XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
key: <32 random bytes, base64>
check: <8 hex>
```

`id` = `HKDF(secret, "BRV1 keyfile id")`, first 15 bytes as Crockford base32 (public, used to recognize the file); `check` = first 4 bytes of `SHA-256("BRV1 keyfile check" ‖ secret)`, so a damaged file is caught before scrypt runs.

**Combining.** With a key file, `wrapKey = HKDF(masterKey ‖ HKDF(secret, "BRV1 keyfile secret"), "BRV1 wrap key|keyfile")` and the private key's AAD becomes `BRV1|private|<installation id>|<user id>|keyfile`. The key settings (`kdf` JSON) list the factor and the file's `id`. **Fails closed:** removing the factor from the database makes the app derive a different key with a different AAD, so the private key does not open; an unknown factor kind is refused, never skipped. A file with another `id` is refused before scrypt runs and does not count as a wrong attempt (the `id` is public anyway). `localKey` does not depend on the key file.

**Recovery code.** Still opens the private key without the key file (losing the file must not lose the vault). Using it removes the key file factor; the person can add a new one.

**Quick unlock** keeps the opened private key, so on that computer it skips the key file while it lasts; adding a key file turns quick unlock off.

**Handling the file.** The app reads a key file only in its main process, from a file the person picks in a Windows dialog; the window gets a short-lived token, the file's `id` and its name, never the key. While the vault is open the key file's secret stays in memory next to the private key (wiped on lock), so asking for the master password again and saving a copy work. Optionally the app remembers *where* the file is on this computer (the path, never the contents). A new key file is written, read back and checked before the vault starts needing it.

**Key strength.** A person can choose N = 2^17 (Standard), 2^18, 2^19 or 2^20 (1 GiB of memory). Changing it re-seals the private key with a new salt, right away, after the master password (and the open key file) is checked; changing the master password or key file keeps the chosen strength. The app measures the chosen level once on the computer and warns above 8 seconds.

**Collection settings** (e.g. "check fingerprints before sharing"): sealed with `HKDF(collectionKey, "BRV1 settings")`, AAD `BRV1|settings|<collection uid>|<key version>`, so only members can read or change them; settings that can't be opened count as the strictest.

## 6. Sharing and removing people (team connections)

- **Roles** view / edit / manage. A workspace Viewer always gets view.
- **Member authorization.** Every member row carries `wrap_auth`: the wrapper's public key and `HMAC-SHA256(HKDF(X25519(wrapper, member), salt = wrapper_pub ‖ member_pub, "BRV1 member auth"), "BRV1|member|<collection uid>|<key version>|<user id>|<kind>|" ‖ SHA-256(wrapped key))`. A wrapped key is used only if the person vouched for it themselves, or, for a **shared** collection only, someone of the same connection whose key this computer knows (section 7) did; once accepted, the person vouches for it themselves. Rows without a valid authorization are ignored. This stops anyone who can write the database from slipping in a collection (even one named "Personal") whose key they know.
- **Removing someone** makes a new collection key (`key_version + 1`); all items, their history and the name are re-encrypted and re-wrapped for the remaining members **in one transaction**, and the removed person's row is deleted. Writes check the key version, so nothing is saved with an old key after a rotation. Files keep their content; only their sealed keys are re-sealed. A removed member who had already saved a file's key could still open that old stored file if they can reach the storage (the same as anything they already saw).
- **Edit locks:** one person edits an item at a time.
- **Access log** (team workspaces): who viewed, copied, changed, shared, removed, moved, imported, exported; never secret values. Kept one year, readable by managers of the collection.

## 7. Trusting other people's public keys

An administrator could replace a colleague's public key in the database before someone shares a collection with that colleague. Defences:

- **Trust on first use:** each computer remembers the public keys it has seen per connection. If a key changes, sharing with that person (and re-wrapping for them) is refused until the user confirms the new fingerprint.
- **Fingerprints:** SHA-256 of the public key (SPKI), first 15 bytes as 24 Crockford base32 characters in groups of 4. Each person sees their own in the Vault settings, and the sharing dialog shows the other person's, to compare over another channel.

**Known limit:** without comparing fingerprints, a person whose key was swapped *before* this computer ever saw it can be impersonated.

**Required fingerprint check** (team connections, in development, plan 35): a shared collection can require that new members are added only after their fingerprint was compared and marked as checked on the sharing computer (the check is remembered with the key it was made for; a changed key is unchecked again). The setting is stored in the collection's sealed settings (section 5a), so only members can turn it off; settings that are missing or can't be opened count as required (a new shared collection gets sealed settings at once, so an empty column is never a valid state), and removing someone re-seals them with the new collection key. The team rules (section 7a) can require it for every shared collection. People who were members before it was turned on stay, marked as unchecked. This closes the first-use gap above for new members, as long as people actually compare.

## 7a. Team rules (in development, plan 35)

Administrators of a server connection can set the least protection every vault on it must have, stored in the connection's database (`app_meta.vault_policy`): the longest idle time before locking, locking when minimized, quick unlock forbidden, the plain-text export forbidden, a lowest key strength (a weaker vault is re-sealed at that strength when its owner next unlocks with the master password), a required key file (the vault opens, but only the step to add a key file is available until one is added; nobody is locked out of their own vault), and a required fingerprint check. Each computer applies the stricter of its own settings and the rules. Making a rule stricter needs a Team license; loosening never does. Everyone on the connection is notified when the rules change, without details.

**These rules are enforced by the app, not by cryptography.** Anyone who can write the connection's database can change or remove them (the same as roles and the access log), and a rule that can't be read counts as no rule. They protect against careless use, not against the database's administrator.

## 8. Memory, locking and the clipboard

- One vault is open at a time. Keys are kept in `Buffer`s and overwritten with zeros when the vault locks. JavaScript strings (decrypted JSON during one call) can't be wiped reliably; this is a known limit.
- The vault locks on: the *Lock* button or Ctrl Shift L; idle (10 minutes by default, 1–60); Windows lock screen; sleep; one minute after the window is hidden to the tray; switching workspace or person; sign-out; quitting. Optional (off by default): when the window is minimized, after 1 or 5 minutes in another window, and when a copied secret is cleared from the clipboard.
- **Per-item flags** *ask for the master password* and *don't allow copying* are stored inside the item's encrypted content, so someone without the collection key can't remove them. With the first, showing a secret, copying it, saving a file of the item, showing an earlier version (the stricter of the item and that version) and an encrypted export containing it each need the master password again, every time; it is checked like unlocking and counts toward the same failure limit. With the second, or the per-computer *never copy* setting, the main process refuses to copy. Both are enforced by the app: they protect against someone using an unlocked computer, not against malware running as the same user or a member editing the item (anyone who can edit an item can change its flags; turning *ask for the master password* off needs the master password too, so it can't be removed at an unlocked computer).
- **Quick unlock** (off by default): the private key is kept with Windows DPAPI (`safeStorage`) for 1, 8 or 24 hours and at most 5 uses. It protects against other Windows users and stolen files, not against malware running as the same user.
- Copying happens in the main process. The clipboard is cleared after 30 seconds (configurable) only if it still holds the same text, and when the vault locks or the app quits.
- Wrong master passwords, recovery codes, export confirmations and carried-key claims share one counter: 5 failures, then 30 seconds.

## 9. Backups and moving to another connection

Backups copy the Vault's tables and files as they are (ciphertext). To let a vault move to another connection, a backup also carries the members' **sealed** private keys (sealed by their master password and recovery code), bound to the original connection and user. On the new connection each person opens them once with their old master password or recovery code, and the collection keys are re-wrapped for their key there. Consequence: whoever holds a backup file can try to guess master passwords offline, exactly like someone holding a database dump; scrypt and the strength rule are the protection, and a backup password adds a layer.

## 10. Known limits (summary)

1. Trust on first use (section 7).
2. Roles, the access log and the team rules (section 7a) are enforced by the app, not by cryptography. A member with database access already holds the collection key, so they can raise their own role or edit the log; contents they don't hold a key for stay safe.
3. Anyone who can write the database can delete data or restore old rows (availability, rollback).
4. Malware on the computer while the vault is open.
5. Metadata (section 1) is visible to whoever can read the database.
6. Decrypted strings may stay in memory until garbage collection.
7. No third-party audit yet. Design, code and the internal review were done by the same small team.

## 11. Internal review

An internal review (December 2026) found and fixed two high-severity issues before release: the person's own public key was read from the database instead of derived from the private key (H1), and wrapped collection keys did not say who made them, so collections could be slipped in through the database (H2; fixed with member authorization, section 6). Medium and low findings (a held import file kept after locking, the clipboard left filled on quit, file names in notifications, a file-handle leak) were fixed as well.

A second internal review (December 2026, step 36.8) of the plan 35 features found two medium issues, both fixed before release: an empty collection-settings column turned the required fingerprint check off (now missing settings count as required, M5), and *ask for the master password* could be unticked without the master password at an unlocked computer (M6). Shared collections made before this version count as "fingerprint required" until a manager turns it off once.

## Changes

| Date | App version | Change |
|---|---|---|
| 2026-12-09 | next | Internal review 36.8: turning *ask for the master password* off needs the master password; missing collection settings count as "fingerprint required" (sections 7, 8) |
| 2026-12-09 | next | Required fingerprint check per shared collection and team rules (sections 7, 7a, 10; step 36.5) |
| 2026-12-09 | next | Per-item *ask again* / *no copy* flags, key strength in the app, faster locking (sections 5a, 8; step 36.4) |
| 2026-12-09 | next | Key files, key strength and sealed collection settings added to the core (section 5a, plan 35 step 36.2) |
| 2026-12-08 | 0.9.5 | First public version (Vault Beta) |
