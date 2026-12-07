# Roadmap

The plan for Bosun: a free, Rust-based replacement for Burp Suite Professional and OWASP ZAP, for
homelabbers, hobbyists and individual security testers. This file holds the work still to do. The "Next" list sets the order; the index and details cover the
work packages (WP-01 to WP-90).
Each phase ends with something usable and tested. Tick items off as they land, and add new work here as a work
package rather than in issues alone.

Guiding goals, which apply to every milestone:

- **Coverage.** Everything Burp Pro and ZAP do for a single tester: proxy, manual tools, automated scanning and
  out-of-band testing.
- **Efficiency.** A low memory footprint, with budgets enforced in CI. Fast on large histories.
- **An iron-tight security posture.** Hostile content is the default. See `docs/threat-model.md`, and keep it in
  step with every change.
- **One engine, every front end.** The web UI (local, or in a container under Docker or Podman), the desktop app
  (WinUI 3 on Windows, Tauri on macOS and Linux), the CLI and later a TUI. All of them use the same authenticated
  API.

Legend: `[x]` done, `[ ]` to do, `[~]` partly done. Finished work moves to `docs/releases.md`.

---
## Where we are (2026-12-07): resume here

**Released:** v0.3.0 (2026-12-03) and v0.2.0 (2026-11-28), with signed binaries for six targets, multi-arch images,
an SBOM and checksums (`docs/releases-verify.md`). The desktop shell and its unsigned installers, the docs site
(published on GitHub Pages), the Chrome for Testing download, encrypted projects and the reverse proxy mode are in
v0.3.0.

**On `main`, not yet in a release:** the plugin host and SDK (WP-61, WP-62), portable mode, `bosun run` and the
docs that lead with them (WP-88 to WP-90), the scanner-drop fix, the UI overhaul round 2 (PR #75: rail, tabs,
rebindable shortcuts, themes, density, scope chip, curl paste, Repeater editing) and the dependency updates. A v0.4.0
is due once `main` is green and the dependency work below is in; see "Next".

**Repo state:** `MacLeodTech/Bosun` is public. `main` is protected with required checks, and CI runs on GitHub-hosted
runners only (never the homelab pools; no `RUNNER` variable). The working tree is `main` plus one working branch at a
time; a finished branch is merged and deleted (local, remote and worktree) the same day. Open PRs: #74 (`openssl-src`
400 and one more, in the cargo group) and #76 (`sha2`, `ipnet` and `aes` 0.9 in `/fuzz`). Both fail on real code
changes, not flakes. #73 (`aes`) was closed in favour of #76.

**CI health (found 2026-12-07):**
- `main`'s coverage job was red since 2026-12-04: the plugin tests build the wasm example plugins, and
  `cargo llvm-cov` leaks its flags through `CARGO_ENCODED_RUSTFLAGS`, which the tests did not clear (the wasm target has
  no profiler runtime). Fixed on branch `roadmap-levelset`, not yet merged.
- The Dependabot Updates failures are not a bug in our CI: they are three security-update jobs for `rsa`
  (RUSTSEC-2023-0071, the one ignored in `deny.toml`) that end with `update_not_possible`. Dependabot sees `rsa` 0.10.0
  as the latest release, but "the latest possible version that can be installed is 0.9.10", because `openidconnect` and
  the pinned RustCrypto 0.10 crates in `bosun-oast` need 0.9. The jobs re-run on each push to `main`, so the failures
  repeat until `rsa` moves. They clear when `bosun-oast` and the OIDC stack are on `rsa` 0.10 (see the dependency
  candidate in item 10); whether 0.10.0 fixes the advisory is not yet checked. Until then they are noise.

**Waiting on the owner (none of these blocks the engineering order below):**
- Hands-on look at the new UI in a browser, and the UI-0 baseline (task script times; "before" screenshots). Nothing in
  the overhaul has been checked by eye. Screenshots are made by `BOSUN_E2E_SHOTS=1 npm test` in `e2e/`.
- The screen-reader pass (NVDA, VoiceOver or Orca) on the dock, tabs, rail, menus and tables (WP-73).
- The Windows install-script test, and a go-ahead to replace the README's "Open browser is unverified" line once the
  platform checks have run on the `bosun run` step (WP-88 to WP-90).
- Look up the pending BOSUN Class 9 filing (serial 98940487) and pick a domain.
- Confirm that security review 3 (the v0.2 gate) was done and recorded; there is no record of it.
- Compare the footprint baselines in `footprint-budgets.json` (idle 21.7 MB, image 40.0 MB; budgets 50 and 60) with the
  numbers the CI `footprint` job prints on GitHub's runners, and adjust.
- Parked until needed: signing accounts (Apple Developer ID, and SignPath Foundation or Azure Trusted Signing; unsigned
  builds ship) and a VPS for the Lookout live test.

**Deferred on purpose:**
- The live Let's Encrypt staging run of Lookout (WP-58): waits for a VPS. A home port-forward and a Cloudflare Tunnel
  were ruled out (delegation needs a public IP answering UDP and TCP port 53). Plan: delegate `oast.haxlabs.xyz`
  (records prepared in the `CloudflareDNS-as-Code` repo, local branch `dns/add-oast-delegation-haxlabs`: `NS oast ->
  ns-oast.haxlabs.xyz.` and a DNS-only `A ns-oast` whose IP becomes the VPS's), run Lookout there with the staging
  directory, add NS and SOA answers at the apex first, then switch to the production CA. Ordinary OAST needs no Lookout:
  the interactsh client works against public servers.
- Assay is on hold (owner). WP-18 (WinUI 3) is dropped: the Tauri shell covers Windows. WireGuard capture is not planned.

**Decisions on record:**
- 2026-12-07: levelset. Order is: green `main`, dependency ports, release v0.4.0, cheap leftovers, then WP-72 as the
  first large package (it is a 1.0 gate item and needs no design).
- 2026-12-05: icons from a set plus drawn ones; one named scope per project (several later); Yaak's curl test inputs
  ported with the MIT notice; request switcher on Alt+P; no scope editing UI in Target (the chip popover does it).
- 2026-12-03: new dependencies approved for the desktop updater (`tauri-plugin-updater`, `tauri-cli` as a build tool)
  and HTTP/3 (WP-74); the plugin engine is `wasmi`, not `wasmtime`. WP-86: remote and local endpoints both allowed;
  helpers in the order explain-response, check drafting, test ideas; a per-project call cap in the first slice.
- 2026-12-02: feed and release signing stays as it is (cosign for releases, the existing key for the advisory feed);
  the docs site is on GitHub Pages; WP-78 does per-OS local capture first; WP-29 keeps passphrase-only key wrapping and
  no body search in encrypted projects; WP-83 keeps the narrowed `WAITFOR DELAY '0:0:N'` rule (N up to 2); build
  caching is the dev-profile change only (sccache and mold wait); WP-18 dropped.
- 2026-11-23: the product keeps the name Bosun. Published artefacts use distinct names: the crates.io crate is
  `bosun-dast` (the binary stays `bosun`), any npm package is under `@macleodtech`. No Burp, Collaborator or ZAP
  branding anywhere.

### Next: one ordered list

Unblocked engineering first, in this order. Items name the work package or doc that holds the detail.

1. **Green `main`.** Merge the coverage fix (branch `roadmap-levelset`). The Dependabot `rsa` failures are expected
   until item 2 and the `rsa` 0.10 candidate land (see "CI health").
2. **Dependency ports (PRs #74, #76).** `aes` 0.9 moved the block-cipher traits (`aes::cipher::BlockEncrypt` and
   `generic_array` are gone), and the interactsh crypto in `bosun-oast` uses them; the `/fuzz` crate has the same bump.
   Port both in one branch (the `oast_interactsh` fuzz target and the `interactsh-live` job cover it), then take both
   PRs. `openssl-src` 400 needs a check of the `legacy-tls-vendored` build (SSLv3, RC4, 3DES). While in
   `bosun-oast`, check whether `rsa` 0.10.0 (now released) can replace the pinned 0.9 stack there, and whether it fixes
   RUSTSEC-2023-0071.
3. **Cut v0.4.0.** Run `Platform checks` (`platforms.yml`) on `main` so the `bosun run` step has run on macOS and
   Windows, and check `release.yml` with a `workflow_dispatch` run (the desktop bundles built for v0.3.0; confirm they
   still do). Release notes come from `docs/releases.md`. Then delete the "On `main`, not yet in a release" paragraph.
4. **Cheap leftovers**, any order, one branch each:
   - UI (`docs/ui-overhaul-plan.md`, "Progress"): split `e2e/tests/ui.spec.ts` (about 2,700 lines, tests share one
     signed-in page, so a shared sign-in helper and numbered file names); the rail clips "Organizer" at 900 px height;
     decide whether AuthMatrix, Spider and Discover need `ErrorState`; run the `curl_parse` fuzz target in CI once.
   - WP-61: a CLI command for the plugin endpoints (the client methods exist); measure the per-call cost
     (`Plugin::call` makes a fresh instance each time) before more hooks run on every flow, then add an instance pool
     only if it matters; a per-plugin memory budget counted against WP-05.
   - WP-78: a UI form for reverse listeners, the key log for the tool engine, guided phone and emulator setup.
5. **WP-72: scanner benchmarks against ZAP.** The first large package. Run the harness, add ground truth for four of five
   targets, DVWA and WebGoat logins, crAPI; publish the numbers. A 1.0 gate item.
6. **Scanner leftovers:** WP-54 (run checks written in WP-50's language; the `requests:` section parses but nothing runs
   it), WP-55 (wider out-of-band XXE), WP-56 (recorded browser logins, token refresh calls), WP-63 (the polish list under
   its entry), WP-53 (a real-browser run on the testbed once it has script-built pages).
7. **WP-86: AI assistance.** The proposal (`docs/proposals/ai-assistance.md`) has the owner's decisions; the first slice
   is a per-project call cap and the "explain this response" helper behind a configured endpoint.
8. **WP-22:** the desktop updater (`tauri-plugin-updater`, design in `docs/desktop-updates.md`, dependency approved;
   needs an update signing key as a release secret). Signing, notarisation, MSIX, Flatpak and the winget submission wait
   for the owner's accounts.
9. **Later, in this order:** WP-74 (HTTP/3), WP-30 then WP-64 (multi-user, then teams), WP-65 (in-container browser),
   WP-66 (Lightpanda; a note on Servo), WP-67 (`bosun-tui`).
10. **Candidates not yet scheduled** (each needs a work package before it is started):
    - From the UI plan, section 9: back and forward through "places"; custom History columns from any header or query
      parameter; a traffic sidebar; a per-flow timing timeline (the proxy must record the phases); themes from a few
      base colours; several saved scopes per project with one active (switching asks first, audits `scope.activate`,
      refused while a scan, crawl or attack runs); process attribution (which local app opened a connection).
    - From `docs/competitive-analysis.md`: WAF detection and evasion hints; API Top 10 checks that are not listed
      (mass assignment, rate limiting); mobile onboarding (WP-78 covers the plans, not a guided flow).
    - Dependencies (`docs/dependencies.md`): replace `openidconnect`/`oauth2` with a hand-written code flow and a JWT
      library only if the old stack (rand 0.8, thiserror 1, base64 0.22, `rsa`) starts to hurt; move `rsa` to 0.10 when
      stable (then drop the pinned older RustCrypto crates in `bosun-oast`; the `rsa` advisory ignore in `deny.toml`
      says why it is there); update `serde-saphyr` when 3.0 is released.
    - Plugin ideas left out by choice (WP-62): scripts in panels with a message channel to the plugin, SDKs for other
      languages.
11. **Phase gate for 1.0:** the docs complete, scanner benchmarks published (item 5), and an external security review
    (the owner decides whether to commission one).


---

## Implementation strategy

All work, from the 2026-11-23 codebase review and from the milestones, is in **work packages WP-01 to WP-90**.
Work package numbers are stable identifiers, not the order. The "Next" list above sets the order now; the phase plan
below is the original grouping, kept for the gates and for the packages that are not started.

Sizes: **S** is about a session, **M** a few sessions, **L** should be split into several pull requests.

### How the phases work

- Phases run in order. Within a phase, the tracks can run in parallel (separate Claude sessions on separate
  branches) as long as each package's dependencies in the index are done.
- Each phase ends at a **gate**: its exit criteria, plus a security review. The review updates the threat model,
  checks every new endpoint for its role check and audit entries, and needs `cargo deny`, Trivy and CodeQL clean.
  From Phase 3 on, every gate is a tagged release.
- **Owner tasks** are things only the owner can do (accounts, purchases, decisions). They are listed above.

### Phase plan

**Phases 0 to 8: done**, apart from the leftovers in the index. v0.2.0 closed Phase 3 and v0.3.0 carried Phases 4 to 7;
the plugin work of Phase 8 (WP-61, WP-62) is on `main` and goes out in v0.4.0. `docs/releases.md` has what each phase
delivered.

**Phase 9: teams, more front ends and 1.0.** Open:
- WP-30, then WP-64; WP-65, WP-66, WP-67, WP-74; WP-86; the rest of WP-78.
- Gate for 1.0: the docs complete, scanner benchmarks published (WP-72), and an external security review (the owner
  decides whether to commission one).

### Platform contracts

Once the package that creates a contract has landed, every later package must use it. This is what makes the
features and the front ends fit together:

- **Outbound traffic from any tool** goes through `Gate::check` and uses the pinned address it returns (WP-10). It
  is recorded with its own `FlowSource`, so the Logger (WP-43) sees it.
- **Buffering** reserves bytes from the memory budget (WP-05).
- **Starting a process** (browsers, crawlers) uses the clean-environment helper (WP-01).
- **Schema changes** are new migrations (WP-35). Existing migrations are never edited.
- **New endpoints:**
  - OpenAPI annotations (WP-13);
  - a `bosun-client` method (WP-14);
  - a CLI subcommand where it is useful from a terminal (WP-26);
  - `caller.require`;
  - an audit entry when they change state.
- **Live updates** go through the event stream with sequence numbers (WP-17).
- **Secrets at rest** (auth configs, client certificates, OAST keys) are sealed with the data key (WP-20). From
  WP-29 on they also go in the encrypted vault (WP-68), never in project rows in the clear.
- **UI** stays under the strict CSP. New screens show up in the Tauri app through its webview without extra work.
  **To add a tool page:** add its id to `web/src/lib/panelids.ts`, an entry in `web/src/lib/panels.ts` (with its rail
  `group` and `icon`), and register its commands with `commands.register([...])` (see `builtin.ts`). Do not add a page
  to `App.svelte`.
- **New server binaries**, such as Lookout, reuse the Docker and Podman pipeline (WP-24) and the server-mode
  features (WP-23).
- **Signed artifacts** (plugins, check feeds, desktop updates) use the signing set up in WP-22 and WP-69.
- **Tests:** UI flows get a Playwright test (WP-36), and every new parser gets a fuzz target.

### How we work: batches

Work goes in batches of work packages that touch different files, run in parallel, then merged together.

1. **Pick the batch from the index.** Choose packages that don't share files. Packages that share the scan API or
   UI go to one agent. New crates and docs make good parallel work.
2. **One agent per package, each in its own worktree and branch.** The brief names the WP, points at this file and
   `CLAUDE.md`, and says: follow the security rules, add tests, no new dependencies (report the need instead), do
   not push or open a PR, commit on the worktree branch, update `roadmap.md` and `docs/releases.md` for what landed,
   and report what is done and what is left.
3. **Merge in order into one working branch**, usually the one that changes shared code first. Expect conflicts in
   `roadmap.md` (the branches start from an older base, so stale index rows reappear: keep the newer state), in
   `web/src/lib/panelids.ts` and `panels.ts` (keep every panel), and in `fuzz/Cargo.toml` and the CI fuzz matrix
   (keep every target).
4. **Check the merged tree**, not just each branch: clippy, `cargo test`, `npm run check` and `npm run build`, the
   docs build, then e2e and the fuzzers where a batch changed them (`scripts/preflight.sh --full`).
5. **One PR**, after the owner confirms. Agent reports are claims until checked: the code and the tests are the
   evidence.
6. **Clean up the same day:** delete the merged branch (local and remote) and remove its worktree, so the tree is
   `main` plus the one branch in use.

### Handing a work package to Claude

Use a prompt like: *"Implement WP-74 from roadmap.md. Read CLAUDE.md and docs/threat-model.md first. Work on a branch
named `wp-74-http3`. Stop and ask before anything the package marks as a decision."*

For packages that are only outlined, ask first: *"Expand WP-30 into a detailed brief: why, design, tasks, tests,
done-when, and how to split it into pull requests. Update roadmap.md with it, then stop."* Review that brief, then
hand over the implementation.

These rules apply to every package:

- One branch and one pull request per batch, so CI runs once on verified work. Don't commit to `main`.
- `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and for UI changes `npm run check` and
  `npm run build` all pass. Every bug fixed gets a regression test.
- Follow CLAUDE.md: `unsafe` stays forbidden, CSP rules, every handler calls `caller.require`, audit entries for
  changes to scope, rules, accounts and tokens. Use the platform contracts above.
- Update `docs/threat-model.md`, `docs/architecture.md`, `README.md` and the example configs when behaviour changes.
- When a package lands, move its details (with a short "Done" note) to `docs/releases.md`, and remove its row from
  the index below. Packages still listed here are open.

### Index

Open work packages only, in the order of the "Next" list. Everything not listed is finished and in `docs/releases.md`,
including WP-18 (dropped); the numbers stay valid in the "Depends on" column. Packages that are only partly open say
what is left.

| Status | WP | Title and what is left | Phase | Size | Depends on |
|---|---|---|---|---|---|
| [~] | WP-61 | Plugin host: done and on `main`. Left: a CLI command for the plugin endpoints, per-call cost measurement and an instance pool if needed, a per-plugin memory budget | 8 | S | WP-05, WP-10, WP-69 |
| [~] | WP-78 | Proxy modes: reverse listener, TLS key log and per-OS capture plans done. Left: a UI form for reverse listeners, key log for the tool engine, guided phone setup | 9 | M | WP-32 |
| [~] | WP-54 | Active scan engine and the testbed. Left: checks written in WP-50's language (nothing runs a `requests:` section yet) | 6 | M | WP-40, WP-49, WP-50 |
| [~] | WP-55 | Core active checks. Left: wider out-of-band XXE coverage | 6 | S | WP-54 |
| [~] | WP-56 | `bosun-auth` and the authorisation matrix. Left: recorded browser logins, token refresh calls | 6 | M | WP-54, WP-68 |
| [~] | WP-63 | Advanced checks: all seven kinds done. Left: the polish lists under its entry | 8 | M | WP-40, WP-53, WP-54 |
| [~] | WP-53 | Browser crawler and the `BrowserEngine` trait. Left: a real-browser run on the testbed (needs script-built pages), the seccomp profile under rootless Docker, the first CI run of the Podman step | 6 | S | WP-01, WP-21, WP-24 |
| [ ] | WP-72 | Scanner benchmarks against ZAP: the harness exists; run it and publish the numbers | 6 | M | WP-55 |
| [~] | WP-22 | Desktop packaging and updates. Bundles built unsigned. Left: the updater, signing, notarisation, MSIX, Flatpak, winget submission, a macOS and Windows smoke run | 3 | L | WP-19, WP-21 |
| [~] | WP-21 | Browser provisioning. Left: a real download and unpack run on macOS and Windows | 3 | S | WP-01 |
| [~] | WP-24 | Docker and Podman. Left: run the Podman job and Quadlet unit on a real runner and VM; compose under `podman compose` | 3 | S | WP-23 |
| [~] | WP-73 | Accessibility. Left: a screen-reader pass (owner) | 5 | S | WP-44 |
| [~] | WP-88 to WP-90 | Portable mode, `bosun run`, docs. Left: the `bosun run` step on macOS and Windows runners, the owner's Windows install-script test, then the README line | 7 | S | WP-14, WP-32, WP-78 |
| [~] | WP-58 | Lookout, the OAST server. Built, ACME done. Left (deferred, needs a VPS): a real-CA run, publishing the image from `release.yml`, a real-host run, NS/SOA answers at the apex, a footprint budget entry | 7 | M | WP-23, WP-24 |
| [ ] | WP-86 | Optional AI assistance (proposal written, decisions made; no code) | 9 | L | WP-49, WP-62 |
| [ ] | WP-74 | HTTP/3 | 9 | L | WP-40 |
| [ ] | WP-30 | Multi-user server semantics | 9 | L | WP-23 |
| [ ] | WP-64 | Teams: OIDC, per-project permissions, collaboration | 9 | L | WP-30, WP-16, WP-17 |
| [ ] | WP-65 | In-container browser over CDP screencast | 9 | L | WP-53, WP-24 |
| [ ] | WP-66 | Alternative browser engines | 9 | M | WP-53 |
| [ ] | WP-67 | `bosun-tui` | 9 | L | WP-14 |
| [~] | WP-80 | Command palette and one shared message viewer: palette, registry and viewer done; History, Repeater and Intercept use the viewer. Left: Intruder results and Findings | 5 | S | WP-44, WP-73 |
| [~] | WP-70 | Docs site: built, tested in CI, published on GitHub Pages with search. Left: a re-read of the pages against a clean install (the Caddy and nginx snippets in `reverse-proxy.md` were not run) | 3 | S | WP-13 |
| [~] | UI | UI overhaul leftovers (`docs/ui-overhaul-plan.md`): split `ui.spec.ts`, rail clipping at 900 px, `ErrorState` decision; owner: UI-0 baseline and a hands-on look | 5 | S | |

---

## Work package details

Open packages only; finished ones are in `docs/releases.md`. Where a package is partly done, only what is left is
described here.

### Front ends and packaging

#### WP-21 Browser provisioning: what is left

- Run the download and unpack on macOS and Windows for real. The layout check is against synthetic archives for all four
  platforms; only the Linux archive has been run, and the Download button end to end has not been pressed in a test (it
  would fetch 200 MB).

#### WP-22 Desktop packaging and updates: what is left

- **Done:** `release.yml` bundles Linux AppImage, deb and rpm (x86_64, aarch64), macOS dmg (both architectures, ad-hoc
  signed, not notarised) and a Windows NSIS setup (x86_64, unsigned) around the engine sidecar; the Linux job installs
  the deb and runs the app headless (`BOSUN_DESKTOP_SMOKE`); a winget manifest template (`packaging/winget`,
  `scripts/winget-manifest.sh`). The design for signed auto-update is `docs/desktop-updates.md`.
- **Left:**
  1. The updater: `tauri-plugin-updater` (approved 2026-12-03) and an update signing key as a release secret. Off by
     default under a managed-environment policy.
  2. Signing and notarisation (needs the owner's accounts), then MSIX if still wanted. A free route to try is SignPath
     Foundation, which signs open-source projects.
  3. A Flatpak; the winget submission (a PR to `microsoft/winget-pkgs`, needs a released Windows installer); Windows on
     ARM is not built; a macOS and Windows smoke run (only Linux has one).

#### WP-24 Docker and Podman: what is left

- Run the Podman CI job and the Quadlet unit (`deploy/podman/bosun.container`) on a real runner and in a VM: the unit
  starts, passes its health check and restarts on failure. Check `compose.example.yaml` under `podman compose`.

#### WP-70 and WP-80: what is left

- WP-70: re-read the pages against a clean install; run the Caddy and nginx snippets in `docs/site/reverse-proxy.md`.
- WP-80: use the shared viewer (`MessageView`, `CodeView`, `DiffView`) in Intruder results and the Findings panel.

#### WP-88 to WP-90: what is left

- `platforms.yml` has a `bosun run` step that has not run on macOS and Windows: run Actions, Platform checks, on `main`
  and fix what it finds. Owner: the Windows install-script test. Then the README's "Open browser is unverified on Windows
  and macOS" line is replaced by the result.

### Scanning

#### WP-53 Browser crawler: what is left

- A run against the testbed once it has script-built pages (the real-browser test finds a script-built link and skips
  when no browser is available). The seccomp profile (`deploy/seccomp/bosun-browser.json`) under rootless Docker, and the
  first CI run of the Podman step of `seccomp-browser`.

#### WP-54 Active scan engine: what is left

- Checks written in WP-50's language. The `requests:` section of a check parses but nothing runs it; the Nuclei
  importer is library-only. **Done when:** a scan of the testbed runs a YAML check with a request template.

#### WP-55 Core active checks: what is left

- Wider out-of-band XXE coverage (blind XXE variants through WP-59's callback channel). **Done when:** each variant has a
  testbed target with a negative case.

#### WP-56 `bosun-auth`: what is left

- Recording a login from the browser, and token refresh calls (a refresh request, as opposed to signing in again).
  Credentials live in the vault. **Done when:** a scan of the testbed's logged-in area stays logged in through a refresh.

#### WP-63 Advanced checks: polish, none blocking

- **DOM XSS:** a Playwright case through the UI; `location = ...` assignments as a sink (the property cannot be wrapped:
  watch navigations instead); findings have no flow (`flow_id` 0) and the browser's loads do not count against
  `max_requests`; no full-scan-through-the-API test against a real browser.
- **Client-side desync:** one probe per origin, from the first URL; the smuggled request is a `GET` only (no `POST`
  pause, no cookie or `Host` variants); HTTP/1.1 only; the `POST` body is not varied; no Playwright case.
- **The rest:** the smuggling checks are timing only (no confirming request that is read as two); no
  `Transfer-Encoding` obfuscations (`xchunked`, tab or space before the colon, duplicated headers); cache poisoning
  tries three headers only; cache deception tries `.css` only (not `;.css`, `%2f`, `%0a` or dot-segment variants); no OAuth
  `state`, PKCE or `response_type` checks on the authorization request; the race check needs a state-changing request
  given as a target, and has no baseline for counters that increase.

#### WP-72 Scanner benchmarks against ZAP

- **Do:** run Bosun and ZAP against OWASP Juice Shop, DVWA, WebGoat, VAmPI/crAPI and the OWASP Benchmark; compare
  detection rate, false positives, scan time and peak memory. Publish the results and repeat each release.
- **Landed:** the harness in `bench/` (compose targets, `run.py`, scoring tests, manual `bench` workflow) and the method
  and an empty results table in `docs/benchmarks.md`. **Left:** a real run (the harness is untested against live
  containers), ground truth for four of the five targets (the OWASP Benchmark reads its own `expectedresults` CSV),
  DVWA and WebGoat logins, crAPI.
- **Done when:** the numbers are published in the docs site.

#### WP-58 Lookout: what is left (deferred, needs a VPS)

- A run against a real CA (Let's Encrypt staging) on a real delegated zone; publishing the image from `release.yml`;
  the container and Quadlet unit on a real host; NS, SOA and glue answers for the apex (only A, AAAA and empty answers
  today, so delegation depends on resolvers tolerating that; add before relying on it publicly); a footprint budget entry
  for the Lookout image and idle memory. The plan is under "Deferred on purpose" above.

### Server, plugins and front ends

#### WP-61 Plugin host: loose ends

- A CLI command for the plugin endpoints (client methods `plugins`, `plugins_trust`, `plugins_reload`,
  `plugins_approve` exist). `Plugin::call` makes a fresh instance each time: measure the per-call cost before hooks run
  on every flow, and add an instance pool or a cached pre-instantiated module if it matters. A per-plugin memory budget
  counted against WP-05.

#### WP-78 Proxy modes: what is left

- A UI form for reverse listeners, the TLS key log for the tool engine (Repeater and friends), and guided setup for
  phones and emulators on top of the capture plans. WireGuard is not planned.
- **Done when:** a test client through each mode is recorded and the scope gate still applies; the threat model covers
  the new listener and the key file.

#### WP-86 Optional AI assistance · Phase 9 · L

- **Do:** off by default. Explain a response, suggest test ideas, draft a check from a finding. The user supplies a
  local or remote model endpoint; nothing is sent anywhere until they configure one, and what is sent is shown first.
  Model output is untrusted input: never executed or rendered as HTML, and any request it proposes goes through the gate
  and needs approval. No agent mode without a separate decision.
- **Decided (2026-12-03):** remote and local endpoints both allowed; order of helpers explain-response, check drafting,
  test ideas; a per-project call cap in the first slice. The proposal is `docs/proposals/ai-assistance.md`.
- **Done when:** the threat model covers it; tests show that nothing leaves without configuration and that proposed
  requests are gated.

#### WP-30 Multi-user server semantics · Phase 9 · L

- **Why:** all users share one intercept queue and one history; proxy traffic isn't linked to any user; proxy auth is
  one shared plaintext credential, with no brute-force limit.
- **Do:** proxy credentials per user (a username plus an API token with a `proxy` scope); record which user sent each
  flow and filter history by user; intercept queues per user, or claiming an item so others can't act on it;
  rate-limit failed proxy authentication.

#### WP-64 Teams: OIDC, per-project permissions, collaboration · Phase 9 · L

- **Do:** OIDC sign-in, per-project permissions, and collaboration (shared projects with live updates over the WP-17
  event stream). Builds on WP-30's per-user attribution.
- **Done when:** two users on one server see each other's work live and can't open projects they aren't allowed to.

#### WP-65 In-container browser over CDP screencast · Phase 9 · L

- **Do:** a browser inside the container (WP-53's engine), streamed into the web UI over a CDP screencast, so server
  users can browse through the proxy without configuring their own browser. Input events go through the API with role
  checks; the stream is shown without executing target content in the UI's origin.
- **Done when:** a Playwright test browses the testbed through the streamed browser.

#### WP-66 Alternative browser engines · Phase 9 · M

- **Do:** Lightpanda as an opt-in fast crawler engine behind the `BrowserEngine` trait, falling back to Chromium when a
  page breaks. Keep a note here on Servo's progress as an embeddable pure-Rust engine.
- **Done when:** the crawler runs on Lightpanda with the fallback tested.

#### WP-67 `bosun-tui` · Phase 9 · L

- **Do:** a ratatui client over the API using `bosun-client` (WP-14): history, intercept, Repeater, scan progress.
- **Done when:** the TUI can intercept and forward a request against a test engine.

#### WP-74 HTTP/3 · Phase 9 · L

- **Do:** HTTP/3 (QUIC) for the client side (the browser to the proxy) and upstream, on a rustls-based QUIC stack
  (approved 2026-12-03), with recording and interception like HTTP/2.
- **Done when:** a browser using HTTP/3 through the proxy is recorded, and an upstream HTTP/3-only test server is
  reachable.

### UI

#### UI leftovers

- From `docs/ui-overhaul-plan.md`: split `e2e/tests/ui.spec.ts`; the rail clips "Organizer" at 900 px height; decide
  whether AuthMatrix, Spider and Discover need `ErrorState`. Owner: the UI-0 baseline and a look in a browser.
- Later candidates from the same plan (section 9) are in the "Next" list, item 12.

---

## Open feature items by milestone

Everything else in M1 to M8 is done and recorded in `docs/releases.md`.

- **M1 Proxy:** HTTP/3 for the client side and upstream (WP-74).
- **M5 Active scanning:** checks written in the YAML check language (WP-54); recorded browser logins and token refresh
  (WP-56); out-of-band XXE variants (WP-55).
- **M6 OAST:** Lookout live run and image publishing (WP-58, deferred).
- **M7 Plugins:** SDKs for other languages (WP-62, by choice not started); a plugin CLI and an instance pool if the
  measurement asks for one (WP-61).
- **M8 Teams, containers, engines and the TUI:** multi-user semantics and teams (WP-30, WP-64); the in-container
  browser (WP-65); Lightpanda and a note on Servo (WP-66); `bosun-tui` (WP-67); the rest of the proxy modes (WP-78);
  optional AI assistance (WP-86).
- **Release and packaging:** the desktop updater, signing, notarisation and MSIX (WP-22); the owner's name check
  (Class 9 filing, domain).
- **Quality, performance and security:** published scanner benchmarks (WP-72); a security review at each gate
  (review 3, the v0.2 gate, has no record); the screen-reader pass (WP-73).

### Housekeeping

- The macOS test job is still not in the per-PR CI (paused 2026-11-23: GitHub's macOS runners queue or cancel often
  and a macOS minute costs ten times a Linux one). `platforms.yml` builds the engine and runs the platform checks on
  macOS (Intel and Apple silicon), Windows and Linux every Sunday and on demand. Decide whether to add `cargo test` on
  macOS there, and whether the release gate needs it.
- Dependabot: consider a group for `github/codeql-action/*`, because `init`, `analyze` and `upload-sarif` must be the
  same version and Dependabot opens them as three PRs.
