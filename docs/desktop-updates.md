# Design: signed auto-update for the desktop app

Status (2026-12-16): the check and the install are built (the install is untested against a real release). The dependency was approved on 2026-12-03 and the update key
was made on 2026-12-16 (public half in `crates/bosun-desktop/update-key.pub`, private half in the release secrets
`TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`). Done: policy and refusal rules (`update.rs`), the
daily check and its status file (`checker.rs`), the engine's read-only endpoint and audited switch (`GET /desktop/update`,
`PUT /desktop/update/settings`), the Settings row, the install action (`POST /desktop/update/install`, a button with a confirmation, one line to the shell's focus socket,
the shell downloads, verifies and installs, then restarts), and the release workflow (signed updater files and the feed).
Not done: a real run against a published release (the first one that carries the feed). The sections below are the design; "Work to do" at the end says what is left.

## Goals and non-goals

- A person who installed the desktop app can learn that a release exists and install it without a trip to GitHub.
- An update is only ever installed if it was signed by the project. A compromised download host, a hijacked
  network path or a poisoned CDN must not be able to run code on a tester's machine. This is a security tool used
  next to hostile targets; its updater is high-value attack surface.
- Off by default wherever an administrator manages the machine, and always switchable off.
- Not goals: updating the engine without the shell (they ship in one bundle and are one version), delta updates,
  background installs without the user's say-so, updating a package-manager install (winget, deb, rpm: those update
  through their own tool).

## What gets updated, and by whom

| Install | Updated by | Updater in the app |
|---|---|---|
| Windows NSIS setup (and winget) | The app's updater, or `winget upgrade` | On for the setup install; hidden when installed by winget |
| macOS dmg | The app's updater | On |
| Linux AppImage | The app's updater (replaces the file) | On |
| Linux deb or rpm | `apt`, `dnf` | Never: the package manager owns the files |

The shell can tell which install it is from its own path (inside `/usr/bin` means a package; `APPIMAGE` set means an
AppImage). Everything else treats it as self-managed.

## The feed

A static JSON file, `bosun-desktop-update.json`, attached to each GitHub release and also served from the stable
URL `https://github.com/MacLeodTech/Bosun/releases/latest/download/bosun-desktop-update.json`:

```json
{ "version": "0.3.0", "pub_date": "2026-12-20T10:00:00Z", "notes": "...",
  "platforms": { "linux-x86_64": { "url": ".../bosun-desktop-v0.3.0-x86_64-unknown-linux-gnu.AppImage", "signature": "<minisign signature>" }, "...": {} } }
```

This is the format Tauri's updater plugin reads, which is the reason for choosing it (see "The one dependency").

## Signing

Two independent layers; the app checks the first, a person can check the second:

1. **The update signature (checked by the app).** Each updatable file is signed with an Ed25519 key (minisign
   format, as Tauri's updater uses). The public key is compiled into the app; the private key lives only in a GitHub
   Actions secret for the release job, the same arrangement as `ADVISORY_SIGNING_KEY` for the advisory feed. A file
   whose signature does not verify against the compiled-in key is deleted and never run.
2. **Cosign (checked by people).** Every release file already carries a keyless cosign bundle
   (`docs/releases-verify.md`). The app does not verify it (it would pull in a Sigstore client), but the feed itself
   is also listed in `SHA256SUMS` and signed, so an auditor can compare.

Key rotation: the app trusts a list of up to two public keys, so a new key ships in one release and the old one
signs the release after it. A lost or leaked key means a manual reinstall for everyone; the key is therefore kept
offline-backed and only used by the release workflow. Downgrades are refused: the app only offers a version higher
than its own.

OS code signing (Authenticode, Apple notarisation) is separate and still waits for the owner's accounts (WP-22). The
update signature does not replace it: it protects the update channel, while OS signing is what keeps SmartScreen and
Gatekeeper quiet.

## Policy: off by default under a managed environment

Settings, in order of precedence (the first that exists wins):

1. **Machine policy.** Windows registry `HKLM\Software\Policies\Bosun\AutoUpdate` (DWORD, 0 or 1); macOS
   configuration profile key `AutoUpdate` in `dev.bosun.desktop`; Linux `/etc/bosun/policy.toml` (`auto_update =
   false`). When present the user cannot change it, and the settings page shows it as managed.
2. **Managed-environment detection.** If no policy value exists but the machine looks managed (a domain-joined or
   MDM-enrolled Windows or macOS machine; `/etc/bosun/policy.toml` exists at all on Linux), updates are off.
3. **User setting**, in the app's settings: "Check for updates" (default on for self-managed installs, off for the
   rest, as above). It only ever checks and tells; installing always needs a click.

With updates off the app makes no request to GitHub at all. Checking sends only a plain GET to the feed URL (the
version goes in the user agent and nothing else; no identifier, no telemetry).

## Where the code runs, and the security rules

The shell has no Tauri IPC (`docs/threat-model.md`), and an updater must not change that. So:

- The check and the download run in the shell's Rust process, never in the webview. The UI gets a read-only
  "update available" hint over the existing authenticated API (`GET /api/v1/desktop/update`, viewer role, served by
  the engine from a file the shell writes), and a "restart to update" action that is a request to the shell on its
  loopback focus socket, not an IPC command.
- Only the compiled-in feed URL and the file URLs under it are contacted; the same navigation filter rule applies:
  no URL from the feed is ever shown in, or opened by, the webview.
- The installer runs only after the user confirms and after verification. The plugin holds the download in memory
  and checks the signature against the compiled-in key before it installs anything, so a file that fails is dropped
  with nothing replaced.
- Every check, download, verification failure and install is audited.

## The one dependency

The signature check and the replace-and-restart steps are the part to buy rather than write. The standard answer is
`tauri-plugin-updater` (Apache-2.0 or MIT, maintained with Tauri), which adds the plugin, its signature crate
(`minisign-verify`) and a download client. **This needs the owner's approval** (the rule: ask before adding a
dependency), so nothing has been added. The alternative is to write the verification ourselves with `ring`, which is
already in the tree (Ed25519 is a few lines), and to hand-write the per-OS install step; that is more code in the
most sensitive path, so the plugin is the recommendation. Either way the plugin's own IPC commands stay off: the
window's capability set remains empty and the shell calls the Rust API directly.

Building bundles also needs `tauri-cli` (`cargo install tauri-cli`), a build tool and not part of the app. The
release workflow already uses it for the installers (pinned in `release.yml`); updates would additionally have it
write the `.sig` files.

## Work to do

1. Done: approval of `tauri-plugin-updater`; the key pair and the release secrets.
2. Done, untested in CI: the release workflow signs each updatable bundle and builds `bosun-desktop-update.json`.
   Left: the first tagged release will show whether the bundler's file names are what `release.yml` expects.
3. Shell: policy reading, install-kind detection and the check are done. The verified download and install, and the restart, are done (the plugin does the download and the signature check).
4. Engine and UI: the read-only endpoint and the settings row are done. The install action with its confirmation is done.
5. Done: tests for the rules, the endpoint and the audit, and (in `checker.rs`) tests that run the plugin against a local
   server with a throwaway key: a good update downloads and verifies (the control), and a changed file, a truncated
   file (cut short, and dropped mid-body), an older genuinely signed release announced as a new one, a signature with
   no version, the same or a lower version, and a platform with no entry are all refused. The configuration sets
   `requireSignedVersion`, so a signature must name the version it was made for (the bundler writes it) and the feed's
   version must match it; the feed itself is not signed. Policy precedence is unit tested per platform.
6. Done: the threat model has a "Desktop updates" section.
