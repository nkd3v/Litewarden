# Litewarden

A lightweight, fast-starting desktop password manager for **Bitwarden** and **Vaultwarden** accounts, built with [Tauri 2](https://tauri.app).

Litewarden is an independent alternative to the official [Bitwarden desktop client](https://github.com/bitwarden/clients). It shares no code with it and is **not affiliated with Bitwarden Inc.** It uses the system webview instead of bundling Chromium, keeps all cryptography in Rust, and ships a framework-free UI of about 15 KB gzipped.

## Features

- Log in to bitwarden.com, bitwarden.eu or any self-hosted Bitwarden/Vaultwarden server
- Master password login with PBKDF2-SHA256 or Argon2id, plus personal API key login
- Log in with a passkey from Windows Hello, a security key or your phone via QR code (Windows only); see [Passkey login](#passkey-login)
- Two-step login: authenticator app, email and YubiKey OTP, with "remember this device"; new-device email verification
- [Two accounts backing each other up](#two-accounts), for example bitwarden.com and your own Vaultwarden
- Offline unlock from an encrypted local cache, auto-lock after inactivity, lock with Ctrl+L
- Browse logins, cards, identities, secure notes and SSH keys; filter by type, folder, organization, favorites and trash
- Instant search over names, usernames and websites; a virtualised list handles vaults with thousands of items
- Live TOTP codes (otpauth://, Base32 and Steam Guard)
- Copy to clipboard with auto-clear; copied secrets are excluded from clipboard history and cloud clipboard where the OS supports it
- Master password re-prompt for protected items
- Create and edit logins and secure notes; edit name, notes, folder, favorite and custom fields of any item type; move to trash, restore and delete forever; create folders
- Organization items, including per-item cipher keys
- Password generator
- Light and dark themes that follow the OS

### Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| Ctrl/Cmd+F | Search |
| ↑ / ↓ | Move through the list |
| Ctrl/Cmd+U | Copy username of the selected item |
| Ctrl/Cmd+P | Copy password |
| Ctrl/Cmd+T | Copy TOTP code |
| Ctrl/Cmd+N | New item |
| Ctrl/Cmd+L | Lock |

## Syncing

Unlocking shows the cached vault at once, then syncs. A sync, then or from the sync button, asks the server whether the account has changed and downloads the vault only if it has. The server cannot send single changes, so it is then downloaded whole.

## Two accounts

In Settings, **Add a second account for backup** signs in to another account, typically a Vaultwarden server next to bitwarden.com. The two are shown as one vault, and unlocking the first unlocks both.

- **On sync**, whichever server answers first is shown at once; the other is added when it arrives.
- **Backup:** after both have synced, items missing from one are copied to the other, in folders of the same name. Creating, editing, trashing, restoring and deleting is then done on both, and changes made elsewhere (web vault, phone) are carried over at the next sync.
- **Nothing is destroyed by mirroring.** An item deleted for good elsewhere only moves to the other trash. If both copies changed, the newer wins and the older is kept as a separate "(conflict from …)" item. If most items vanish from one server at once, deletions are not copied.
- **Status:** the bottom of the item list and Settings say when the last backup finished, or why it did not, and how many seconds each server's download and upload took.
- **Not backed up:** organization items, attachments, Sends, and items Litewarden cannot decrypt.
- **First run:** items that are identical on both are matched. Ones that differ in any way are both kept, so you may see near-duplicates if the accounts were filled separately.
- **Security:** the second account's vault key is stored encrypted with the first account's, so the first account's master password protects both.
- A server that is unreachable does not stop you reading the vault. Editing an item needs the server that holds the shown copy, normally the first one.
- Removing the second account deletes nothing on either server.

## Passkey login

**Log in with passkey** on the login screen uses a passkey saved for login in your web vault (Settings → Security → Master password → Log in with passkey). Choose the server, click the button and confirm with Windows Hello or a security key. No email address or two-step code is needed.

A passkey added under **Two-step login** is a different kind and is rejected here. Windows Hello generally keeps one passkey per account and website, so adding a login passkey on the same PC can replace a two-step one: keep another two-step method and your recovery code at hand.

- **Server:** bitwarden.com, bitwarden.eu, Bitwarden self-hosted, or a Vaultwarden version that includes passkey login (merged upstream on 30 November 2026).
- **Master password:** you are not asked for it if the passkey is set up for vault encryption *and* both Windows (WebAuthn API version 4 or later) and the authenticator support the PRF extension. Otherwise, including on Windows 10, the passkey logs you in and you enter your master password to decrypt the vault.
- **Unlocking** a locked vault uses the master password, or [Windows Hello or Touch ID](#quick-unlock).
- **macOS and Linux** don't show the buttons yet.

### With your phone (QR code)

**Use a passkey on your phone** shows a QR code, like a web browser does. Scan it with the camera of an Android phone (or an iPhone) that holds your login passkey, then confirm on the phone. It works on Windows 10 too, whose own passkey dialog has no QR code.

- Bluetooth must be on, on both the computer and the phone. It only proves that the phone is nearby; nothing needs to be paired.
- Both devices need internet access. The login travels through a relay run by Google (Android) or Apple (iPhone), end-to-end encrypted. The relay is reached directly, not through the system proxy.
- The same rules as above apply to the master password, except that the Windows version doesn't matter: if the passkey is set up for vault encryption and the phone supports PRF, you are not asked for it.
- The phone is not remembered; scan a new code each time.

## Quick unlock

Turn on **Unlock with Windows Hello** (or **Touch ID**) in Settings while the vault is unlocked. The lock screen then offers it next to the master password, also after restarting Litewarden. It is turned off by logging out, and items with master password re-prompt still ask for the password.

- **Windows:** needs a Windows Hello PIN. The vault key is stored encrypted with a key derived from a Hello signature, so it cannot be read without your PIN, face or fingerprint. Another program running as you could ask Windows to show a Hello prompt for the same key: don't confirm prompts you did not expect.
- **macOS:** needs Touch ID. The vault key is a data protection keychain item released only after a fingerprint check, and adding or removing a fingerprint invalidates it. This works only in a build signed with a keychain access group entitlement, not in unsigned or development builds.
- **Linux:** not supported.

## Security model

- **Keys never reach the webview.** Key derivation, decryption and encryption happen in Rust (`src-tauri/src/crypto.rs`). The UI receives item names and non-secret fields. Passwords, card numbers, hidden fields and TOTP secrets are sent only when you reveal them, and are copied to the clipboard directly from Rust.
- **Nothing usable is stored in plaintext.** The local cache is the server's encrypted sync data. Access and refresh tokens (and the API key, if used) are encrypted with your vault key, so a stolen data directory is no more useful than the encrypted vault itself.
- **Passkeys are bound to the server you chose.** Litewarden refuses a challenge for any other relying party, and the PRF result that decrypts the vault is never sent anywhere.
- **KDF downgrade protection.** Litewarden refuses PBKDF2 below 5,000 iterations and weak Argon2 parameters.
- **Strict CSP** with no remote content, no inline scripts and a frozen prototype; the webview is given only the event permission.
- Ciphers use Bitwarden's standard formats: AES-256-CBC + HMAC-SHA256 (EncString type 2) and RSA-OAEP for organization keys. Unit tests check the implementation against vectors generated independently with Node.js `crypto` (`src-tauri/tests/vectors.mjs`).

Data is stored in the OS app-data directory (`%APPDATA%\app.litewarden.desktop` on Windows, `~/Library/Application Support/app.litewarden.desktop` on macOS, `~/.local/share/app.litewarden.desktop` on Linux).

## Building

Prerequisites: [Rust](https://rustup.rs) (stable), Node.js 20+ and pnpm, plus the [Tauri system dependencies](https://tauri.app/start/prerequisites/) for your OS (WebView2 on Windows, which ships with Windows 10/11; `webkit2gtk-4.1` and OpenSSL dev packages on Linux).

```sh
pnpm install
pnpm tauri dev          # run in development
pnpm tauri build        # release build and installers (MSI/NSIS, DMG/app, deb/rpm/AppImage)
```

### Tests

```sh
pnpm build                          # the Rust crate embeds dist/
cd src-tauri && cargo test          # crypto vectors, TOTP RFC 6238, generator, end-to-end mock-server flow
```

`tests/flow.rs` runs the vault core against an in-process mock of the Bitwarden API. It covers login with 2FA, sync with token refresh, organization keys, re-prompt, edit with password history, create, trash, lock/unlock from cache, and a check that no secrets reach disk in plaintext. `tests/phone.rs` runs the QR code login against a software phone and a local relay; `cargo test radio -- --ignored` checks that this computer's Bluetooth radio can listen.

### UI preview without a server

`pnpm dev` and open http://localhost:1420 in a browser. Outside Tauri, a mock backend with sample data is used: log in with anything, the 2FA code is `123456`, and the unlock password is `password`. The mock is only included in development builds.

## Compatibility notes

- Bitwarden's servers accept only their own client identifiers, so Litewarden identifies itself as the `desktop` client type and registers as a device named "Litewarden".
- If bitwarden.com asks for a captcha, use API key login.
- Not supported yet: SSO and key-connector accounts, FIDO2/WebAuthn and Duo two-step login, passkeys stored in vault items, unlocking with a passkey, attachments, Sends, collection management, creating organization items, and the newer XChaCha20 (type 7) encryption.

## Contributing

Contributions are welcome. Because Litewarden is also offered under commercial licenses, every contributor must accept the [contributor agreement](Contributors.md) by adding their name to its contributor list in their first pull request. The agreement gives the original author joint copyright in your contribution; you keep full rights to it too, and anything released from it must also be released under a free or open-source license.

## License

Litewarden is Copyright (C) nkd3v and licensed under the **GPLv3 with a FLOSS exception**, modelled on [WinFsp's licensing](https://github.com/winfsp/winfsp/blob/master/License.txt). See [License.txt](License.txt) for the full terms.

- **Everyone** may use, modify and redistribute Litewarden under the GPLv3.
- **Free/open-source projects** may also use the Litewarden core library (the Rust crate in `src-tauri`) and redistribute unmodified Litewarden releases without putting their own project under the GPLv3. Their license must meet the Free Software or Open Source Definition, they must credit "Litewarden, Copyright (C) nkd3v" with a link to this repository in their UI and docs, and they must not be combined with proprietary software.
- **Commercial licenses** are available on request; contact [nkd3v](https://github.com/nkd3v).

Litewarden is not affiliated with Bitwarden, Inc. "Bitwarden" is a trademark of Bitwarden, Inc. and is used here only to describe compatibility.

## Project layout

```
src/                  TypeScript UI (no framework)
  main.ts             routing between login / lock / vault
  auth.ts vault.ts editor.ts dialogs.ts
  ipc.ts              typed wrappers for the Rust commands
  mock.ts             dev-only fake backend
src-tauri/src/
  crypto.rs           KDFs, EncString, RSA
  api.rs              Bitwarden REST client
  passkey/            WebAuthn login: protocol, Windows API, phone via QR code (hybrid/)
  vault.rs            account state, login, sync, item operations (UI-independent)
  mirror.rs           two accounts shown as one and backing each other up
  quick_unlock/       unlock with Windows Hello or Touch ID
  commands.rs         Tauri commands, clipboard
  totp.rs generator.rs models.rs util.rs
```
