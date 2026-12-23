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
## Where we are (2026-12-23, end of day): resume here

**Start here next session:** build **phase 1** of closing the scanner's gaps:
`docs/superpowers/plans/2026-12-23-phase1-bug-fixes.md` on branch `scanner-improvements` (worktree
`~/projects/bosun-scan-targets`; six tasks, ready to build:
SQL injection on `<select>` fields, browser checks signed out, DOM XSS in hash routes, upload content type, the weak
JWT secret list, then measure). Recommended: one session, one independent review at the end.

**Then phase 2**, access control in a normal scan. The design was **approved 2026-12-23** (optional second login;
signed-out and second-user crawls): `docs/superpowers/specs/2026-12-23-scanner-gaps-design.md` and
`plans/2026-12-23-phase2-access-control.md` (same branch). Phases 3 to 5 are planned in less detail beside them.

**Still to settle, before the tasks that need them:** the CSRF finding rule and the limits on login attempts (phase 3,
tasks 1 and 6); licences of the public wordlists (not yet checked); a design for phase 5.

The gap list behind the plans: `docs/scanner-gaps-frameworks-2026-12-23.md`. Committed with the plans.

**Done so far:** items 1 to 7 of `docs/scanner-improvements.md` (branch `scanner-improvements`, tip `655086f`).
Items 8 to 10 are now phases 2 and 5.

**Branches, stacked, all pushed 2026-12-23:**
1. `wp-72-dvwa-gaps` (`~/projects/bosun-wp72`): PR #125 open; its last commit is `58639f3` (XPath/LDAP probes to
   checkboxes and dropdowns).
2. `scan-target-building` (`~/projects/bosun-scan-targets`, tip `82a85eb`): the engine builds scan targets from a
   crawl or history, so the web UI and CLI scan the same way. Reviewed. **Undecided:** merge into `wp-72-dvwa-gaps`,
   open its own PR, or keep.
3. `scanner-improvements` (same worktree, checked out). No PR yet.

`scanner-research-plan` (the main folder, based on `main`) holds this roadmap copy and the research notes.

**Before a PR:** a full OWASP Benchmark run (not done since these changes; last 554/1415, 0 false positives), the
bench gate including VAmPI, and `scripts/preflight.sh --full`.
**Known flaky under load** (pass when rerun): the recorder load test (fails on unchanged `main` too), the two API
sign-in backoff tests, and `plugin_hooks::...without_its_framing_headers...`.

## Where we were (2026-12-17)

**Where we left off (2026-12-17, late):**
- **Order now:** the non-scanner roadmap first; scanner work (WP-72/99/101/102) is parked on purpose and comes back
  once the rest is done. Branch `wp-72-dvwa-gaps` holds 21 scanner commits that are committed locally and **not
  pushed**; keep that branch, and push it only when the owner says.
- **WP-22 (desktop updater):** the check, the engine endpoints, the Settings section, the signed-feed release step
  (#108), the install action, `requireSignedVersion` and the plugin tests against a local server (#111) are merged.
  What is left of WP-22 is in its entry below.
- **CI base image:** #109 renewed the two Trivy ignores for the distroless libssl3/libc6 CVEs to **2026-12-30**. That is
  a deadline, not a fix. Re-checked 2026-12-17: the pinned `distroless/cc-debian12:nonroot` digest is still the current
  upstream one (not rebuilt), so before 2026-12-30 check it again, and bump it or renew the ignores.
- **Flaky tests (fixed 2026-12-17):** the Lookout tests failed when the TCP port matching the system-picked DNS/UDP port
  was taken (binding is now retried), and `a_proxy_nobody_listens_on_is_refused` used a port freed a moment earlier (it
  now uses `127.0.0.1:1`). Also fixed in #111: a late gRPC decode in the message editor overwrote text typed meanwhile
  (the `04-viewer` e2e failure).
- **Next:** WP-30 (per-user proxy auth), slices 1 to 4 in the order of its brief, one commit per slice and one PR after the
  fourth, on a branch of its own (WP-74 is merged as #115; the owner's real-browser check of HTTP/3 is still open).
  Then WP-64. A first release that carries the update feed is also what proves
  the bundler's file names and version binding.

**Released:** v0.5.0 (2026-12-10), v0.4.0 (2026-12-08), v0.3.0 (2026-12-03) and v0.2.0 (2026-11-28), with signed binaries for six targets, multi-arch images,
an SBOM and checksums (`docs/releases-verify.md`). The desktop shell and its unsigned installers, the docs site
(published on GitHub Pages), the Chrome for Testing download, encrypted projects and the reverse proxy mode are in
v0.3.0. The plugin host and SDK, portable mode and `bosun run` are in v0.4.0.

**Repo state:** `MacLeodTech/Bosun` is public. `main` is protected with required checks, and CI runs on GitHub-hosted
runners only (never the homelab pools; no `RUNNER` variable). The working tree is `main` plus one working branch at a
time; a finished branch is merged and deleted (local, remote and worktree) the same day. The `aes` 0.9 port
landed in #78 (it replaced #73, #74 and #76); the open PRs are routine Dependabot bumps.

**CI health (found 2026-12-07):**
- `main`'s coverage job was red since 2026-12-04: the plugin tests build the wasm example plugins, and
  `cargo llvm-cov` leaks its flags through `CARGO_ENCODED_RUSTFLAGS`, which the tests did not clear (the wasm target has
  no profiler runtime). Fixed in #77; confirm `main`'s next coverage run is green.
- The Dependabot Updates jobs now pass. What remains is one open security alert for `rsa` (RUSTSEC-2023-0071, the
  Marvin timing attack, fixed in 0.10.0): `bosun-oast` and the SSO test helper are on `rsa` 0.10, and 0.9.10 is left
  only through `openidconnect` 4.1.0 (the latest), which uses it to verify ID-token signatures with the provider's
  public key. That alert clears when `openidconnect` moves to `rsa` 0.10, or if the OIDC flow is replaced.
- `openssl-src` must stay on the major `openssl-sys` builds (300): another major is an unused copy that drops the
  `ssl3` and `weak-crypto` features. Dependabot ignores that major (see `Cargo.toml`).

**Waiting on the owner (none of these blocks the engineering order below):**
- Hands-on look at the new UI in a browser, and the UI-0 baseline (task script times; "before" screenshots). Nothing in
  the overhaul has been checked by eye. Screenshots are made by `BOSUN_E2E_SHOTS=1 npm test` in `e2e/`.
- The screen-reader pass (NVDA, VoiceOver or Orca) on the dock, tabs, rail, menus and tables (WP-73).
- The first real use of Open browser on macOS. (The Windows install script, `bosun run`, Open browser and the desktop
  installer were hand-tested on 2026-12-10.)
- Scan the QR code in "Phone & emulator setup" with a real phone (WP-78): with the proxy set on the phone, the code
  should open `http://bosun/`. It is made by `qrcodegen` and has not been decoded by anything yet.
- Look up the pending BOSUN Class 9 filing (serial 98940487) and pick a domain.
- Confirm that security review 3 (the v0.2 gate) was done and recorded; there is no record of it.
- Check the image footprint baseline in `footprint-budgets.json` (40.0 MB, budget 60) against what CI prints. The idle
  baseline was set to 25.0 MB from the CI run on 2026-12-08.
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

### Start here: scanner gaps (track 1 of the road to 1.0)

Design: `docs/superpowers/specs/2026-12-21-road-to-1.0-design.md`. Plan:
`docs/superpowers/plans/2026-12-21-scanner-gaps-research-and-build.md`. Research: `docs/scanner-research.md`. OWASP
Top 10:2025 coverage: `docs/owasp-top10.md`.

To start (after PR #125 is merged), tell Claude: *"/superpowers:executing-plans
docs/superpowers/plans/2026-12-21-scanner-gaps-research-and-build.md. Do Task 0 and Phase 1 (research), then stop and
report before any Phase 2 build."* To run one step, name it: *"Execute Task 2 (R2, the WebGoat flapping) only."*

- **Phase 1, research:** Task 1 reach trace plus ZAP, Task 2 WebGoat flapping, Task 3 crAPI and the Benchmark with ZAP,
  Task 4 technique reading, Task 5 clean-app false positives and the OWASP page, Task 6 this roadmap.
- **Phase 2, build** (written when Phase 1 reports): WP-107, WP-108, stability fix, WP-100, 95, 98, then WP-92, 109, 93,
  96, 94, 97, 111, then WP-110. Each step behind `bench/run.py gate`.
- **Checkpoints:** CP1 WebGoat 4 of 4 SQL cases stable over five runs, Juice Shop at least 2 of 4; CP2 equal to or better
  than ZAP on all four targets, the Benchmark and crAPI, with fewer false positives.
- **Owner decisions the plan waits on:** pin target images by digest; run ZAP on the Benchmark first; whether a
  model-guided crawl step is wanted.
- **Not for 1.0:** WP-30, WP-64, WP-65 to WP-67 (teams and multi-user are out; individual use only).

### Next: one ordered list

Unblocked engineering first, in this order. Items name the work package or doc that holds the detail.

1. **Green `main`.** The coverage fix is merged (#77); confirm the next run on `main`.
2. **Dependency ports.** Done: `aes` 0.9 (#78) and `rsa` 0.10 in `bosun-oast` (the pinned older RustCrypto crates are
   gone). Left: `rsa` 0.9 via `openidconnect` (see "CI health"), `aes` 0.8 via `keyring`, and `openssl-src` 400 once
   `openssl-sys` supports it.
3. **v0.4.0 is cut** (2026-12-08); the item number stays so the references below hold.
4. **Cheap leftovers**, any order, one branch each:
   - UI (`docs/ui-overhaul-plan.md`, "Progress"): done: `e2e/tests/ui.spec.ts` is split into numbered files that share one
     page through `e2e/helpers.ts`, the `curl_parse` fuzz target has run green in CI, and the `ErrorState` decision is made
     (no). The rail "Organizer" clipping at 900 px height did not reproduce: a test finds every rail button reachable at
     both sizes, so it needs the owner's look in a browser.
   - WP-78: a phone scan of the QR code on the guided setup page (everything else in WP-78 is done; needs the owner).
5. **WP-72: scanner benchmarks against ZAP.** Run once on 2026-12-09 for Juice Shop, DVWA, WebGoat and VAmPI (numbers in
   `docs/benchmarks.md`). Left: the OWASP Benchmark and crAPI, which would also give a false-positive rate. A 1.0 gate item.
6. **Scanner leftovers:** WP-56 (what is left is small: a real-browser run of the login recorder, multi-step logins), WP-63 (the polish list under
   its entry), WP-53 (a real-browser run on the testbed once it has script-built pages).
7. **WP-86: AI assistance** is done (explain, test ideas, check drafting, call and token caps, `bosun ai`; see
   `docs/releases.md`). What is left of it, and of WP-54's import and insertion-point work, is listed there.
8. **WP-22:** the desktop updater (`tauri-plugin-updater`, design in `docs/desktop-updates.md`, dependency approved;
   needs an update signing key as a release secret). Signing, notarisation, MSIX, Flatpak and the winget submission wait
   for the owner's accounts.
9. **Later, in this order:** WP-30 then WP-64 (multi-user, then teams), WP-65 (in-container browser),
   WP-66 (Lightpanda; a note on Servo), WP-67 (`bosun-tui`).
10. **Candidates not yet scheduled** (each needs a work package before it is started):
    - From the UI plan, section 9: back and forward through "places"; custom History columns from any header or query
      parameter; a traffic sidebar; a per-flow timing timeline (the proxy must record the phases); themes from a few
      base colours; several saved scopes per project with one active (switching asks first, audits `scope.activate`,
      refused while a scan, crawl or attack runs); process attribution (which local app opened a connection).
    - From `docs/competitive-analysis.md`: WAF detection and evasion hints; API Top 10 checks that are not listed
      (mass assignment, rate limiting).
    - Dependencies (`docs/dependencies.md`): replace `openidconnect`/`oauth2` with a hand-written code flow and a JWT
      library only if the old stack (rand 0.8, thiserror 1, base64 0.22, `rsa`) starts to hurt; the `rsa` advisory ignore
      in `deny.toml` goes when `openidconnect` moves to `rsa` 0.10; update `serde-saphyr` when 3.0 is released.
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
the plugin work of Phase 8 (WP-61, WP-62) went out in v0.4.0. `docs/releases.md` has what each phase
delivered.

**Phase 9: teams, more front ends and 1.0.** Open:
- WP-30, then WP-64; WP-65, WP-66, WP-67, WP-74.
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
| [~] | WP-78 | Proxy modes: reverse listener (with its UI form), TLS key log (proxy and tool engine), per-OS capture plans and guided phone and emulator setup done. Left: a phone scan of the QR code (owner) | 9 | M | WP-32 |
| [~] | WP-56 | `bosun-auth`, the authorisation matrix, token refresh and recorded browser logins (done). Left: a real-browser run, multi-step logins | 6 | M | WP-54, WP-68 |
| [~] | WP-63 | Advanced checks: all seven kinds done. Left: the polish lists under its entry | 8 | M | WP-40, WP-53, WP-54 |
| [~] | WP-53 | Browser crawler and the `BrowserEngine` trait. Left: a real-browser run on the testbed (needs script-built pages), the seccomp profile under rootless Docker, the first CI run of the Podman step | 6 | S | WP-01, WP-21, WP-24 |
| [~] | WP-72 | Scanner benchmarks against ZAP: four of six targets run and published; OWASP Benchmark and crAPI left | 6 | M | WP-55 |
| [~] | WP-22 | Desktop packaging and updates. Bundles built unsigned. Left: the updater, signing, notarisation, MSIX, Flatpak, winget submission, a macOS and Windows smoke run | 3 | L | WP-19, WP-21 |
| [~] | WP-21 | Browser provisioning. Left: a real download and unpack run on macOS and Windows | 3 | S | WP-01 |
| [~] | WP-24 | Docker and Podman. Left: run the Podman job and Quadlet unit on a real runner and VM; compose under `podman compose` | 3 | S | WP-23 |
| [~] | WP-73 | Accessibility. Left: a screen-reader pass (owner) | 5 | S | WP-44 |
| [~] | WP-88 to WP-90 | Portable mode, `bosun run`, docs. Left: the `bosun run` step on macOS and Windows runners, the owner's Windows install-script test, then the README line | 7 | S | WP-14, WP-32, WP-78 |
| [~] | WP-58 | Lookout, the OAST server. Built, ACME done. Left (deferred, needs a VPS): a real-CA run, publishing the image from `release.yml`, a real-host run, NS/SOA answers at the apex, a footprint budget entry | 7 | M | WP-23, WP-24 |
| [~] | WP-74 | HTTP/3. All four slices merged (#115). Left: the owner's real-browser check | 9 | L | WP-40 |
| [ ] | WP-30 | Multi-user server semantics | 9 | L | WP-23 |
| [ ] | WP-64 | Teams: OIDC, per-project permissions, collaboration | 9 | L | WP-30, WP-16, WP-17 |
| [ ] | WP-65 | In-container browser over CDP screencast | 9 | L | WP-53, WP-24 |
| [ ] | WP-66 | Alternative browser engines | 9 | M | WP-53 |
| [ ] | WP-67 | `bosun-tui` | 9 | L | WP-14 |
| [x] | WP-80 | Command palette and one shared message viewer: palette, registry and viewer done; History, Repeater, Intercept, Intruder results and Findings use the viewer | 5 | S | WP-44, WP-73 |
| [~] | WP-70 | Docs site: built, tested in CI, published on GitHub Pages with search. Left: a re-read of the pages against a clean install (the Caddy and nginx snippets in `reverse-proxy.md` were not run) | 3 | S | WP-13 |
| [~] | UI | UI overhaul leftovers (`docs/ui-overhaul-plan.md`): rail clipping at 900 px (not reproduced; needs a look); owner: UI-0 baseline and a hands-on look | 5 | S | |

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
  1. The updater (`tauri-plugin-updater`, approved 2026-12-03). **Done (2026-12-16, merged in #108):** the update key
     (public half `crates/bosun-desktop/update-key.pub`, private half in the release secrets `TAURI_SIGNING_PRIVATE_KEY`
     and `..._PASSWORD`, with an offline copy in `pass`); the rules (`update.rs`: install kind, policy order, no downgrade,
     release-host URL only; 13 tests); the daily check and status file (`checker.rs`, run for real: it reached GitHub and
     recorded "no feed yet"); the engine's `GET /desktop/update` (viewer) and `PUT /desktop/update/settings` (admin,
     audited, refused under policy), the shell's events copied into the audit log; the Settings "Updates" section (only
     with a desktop app); the Rust client methods; `release.yml` signs the updater files and builds
     `bosun-desktop-update.json` (the feed step was tried locally with fake files; the bundler step is untested until a
     tagged run); threat-model section. **Done (2026-12-17, merged in #111):** the install
     (`POST /desktop/update/install`: admin, audited, a button with a confirmation; the engine sends one line to the
     shell's focus socket and the shell downloads, verifies and installs, then restarts), `requireSignedVersion`, and
     the plugin tests against a local server (bad signature, truncated, replayed older release, no signed version,
     lower version, wrong platform). **Left:** a real run against the first release that carries the feed (it also
     shows whether the bundler's file names and version binding are as assumed), an e2e test for the Updates section
     (it needs an embedded engine), the audit copy on a timer instead of on the next read, and a run of the Windows and macOS policy
     code paths (only Linux has been run). Off by default under a
     managed-environment policy: done.
  2. Signing and notarisation (needs the owner's accounts), then MSIX if still wanted. A free route to try is SignPath
     Foundation, which signs open-source projects.
  3. A Flatpak; the winget submission (a PR to `microsoft/winget-pkgs`, needs a released Windows installer); Windows on
     ARM is not built; a macOS and Windows smoke run (only Linux has one).

#### WP-24 Docker and Podman: what is left

- Run the Podman CI job and the Quadlet unit (`deploy/podman/bosun.container`) on a real runner and in a VM: the unit
  starts, passes its health check and restarts on failure. Check `compose.example.yaml` under `podman compose`.

#### WP-70 and WP-80: what is left

- WP-70: re-read the pages against a clean install; run the Caddy and nginx snippets in `docs/site/reverse-proxy.md`.
- WP-80: done (see `docs/releases.md`).

#### WP-88 to WP-90: what is left

- Done: the `bosun run` step has run on macOS and Windows runners (2026-12-08, branch `platforms-windows-cacert`, run
  48141788366). On Windows it needed the CI-side fix: `curl.exe` uses schannel, which ignores the per-run CA variables,
  so the step passes `--cacert "$SSL_CERT_FILE"` and `--ssl-no-revoke`. The README's "unverified" line is replaced.
- Done (2026-12-10): the owner's Windows install-script test passed; `docs/releases.md` has the full Windows hand-check.
- Deferred candidate (option B, product side): make `bosun run` work for schannel programs, for example by naming the
  CA in the docs per tool, or an opt-in store-based mode. Only worth it if users hit it; the limit is documented in
  `docs/site/proxy-and-ca.md`.

### Scanning

#### WP-53 Browser crawler: what is left

- A run against the testbed once it has script-built pages (the real-browser test finds a script-built link and skips
  when no browser is available). The seccomp profile (`deploy/seccomp/bosun-browser.json`) under rootless Docker, and the
  first CI run of the Podman step of `seccomp-browser`.

#### WP-56 `bosun-auth`: what is left

- Done (see `docs/releases.md`): token refresh calls, and recording a login in the browser (`POST /login-recordings`,
  saved macros, the Recorded logins panel; the password is a vault placeholder throughout).
- **Left:** a run of the recorder against a real Chrome (only scripted transports so far; a Playwright case needs a
  testbed login page); logins with several steps, or a second factor; a recorder suggestion and a saved-macro editor field for the new `prefetch` (a token
  read from the login page first; the API and the Scans and Spider form fields are done, 2026-12-10); a `bosun` subcommand for recording.

#### WP-63 Advanced checks: polish, none blocking

- **DOM XSS:** (the Playwright case through the UI is done: `tests/12-browser-and-more.spec.ts` scans the testbed's
  `/dom/hash` and its safe twin in a real browser); `location = ...` assignments as a sink (the property cannot be wrapped:
  watch navigations instead); findings have no flow (`flow_id` 0) and the browser's loads do not count against
  `max_requests`; no full-scan-through-the-API test against a real browser.
- **Client-side desync:** one probe per origin, from the first URL; the smuggled request is a `GET` only (no `POST`
  pause, no cookie or `Host` variants); HTTP/1.1 only; the `POST` body is not varied; no Playwright case.
- **The rest:** the smuggling checks confirm CL.TE only (a request that is read as two, at medium strength and up; TE.CL, the
  HTTP/2 downgrade forms and low strength are timing only, and the obfuscations are CL.TE only); the race check needs a state-changing request given as a target; the OAuth request check does not read
  the token endpoint (no code-reuse or verifier check) and does not look at POST authorization requests.

#### WP-72 Scanner benchmarks against ZAP

- **Do:** run Bosun and ZAP against OWASP Juice Shop, DVWA, WebGoat, VAmPI/crAPI and the OWASP Benchmark; compare
  detection rate, false positives, scan time and peak memory. Publish the results and repeat each release.
- **Landed:** the harness in `bench/` and a first live run (2026-12-09) of Bosun and ZAP on Juice Shop, DVWA (signed in),
  WebGoat (signed in) and VAmPI, with ground truth for those four and the logins; results and caveats in
  `docs/benchmarks.md`. The run found harness bugs (fixed) and two Bosun gaps: the crawl obeyed `robots.txt` and followed
  logout links (new `bosun scan --ignore-robots`, `--exclude`). **Left:** the OWASP Benchmark (needs a Maven build and a
  multi-hour scan) and crAPI; neither has run, so no false-positive rate exists yet. Scanner weaknesses the numbers show:
  no coverage of single-page apps (Juice Shop 0 of 4, both tools), and on DVWA misses of SQL injection, command injection
  and reflected XSS that ZAP finds (3 of 8 against 7 of 8). Those are follow-up work, not fixed here.
- **Done when:** the numbers are published in the docs site.

#### WP-58 Lookout: what is left (deferred, needs a VPS)

- A run against a real CA (Let's Encrypt staging) on a real delegated zone; publishing the image from `release.yml`;
  the container and Quadlet unit on a real host; NS, SOA and glue answers for the apex (only A, AAAA and empty answers
  today, so delegation depends on resolvers tolerating that; add before relying on it publicly); a footprint budget entry
  for the Lookout image and idle memory. The plan is under "Deferred on purpose" above.

### Server, plugins and front ends

#### WP-78 Proxy modes: what is left

- The QR code for the `http://bosun/` CA address is on the guided setup page (`qrcodegen`, approved 2026-12-09). Left:
  scan it with a real phone (owner). WireGuard is not planned. (Guided setup and the QR code landed on 2026-12-09, the
  reverse listener form and the tool engine's TLS key log on 2026-12-08; see `docs/releases.md`.)
- **Done when:** a phone can scan the code and reach the CA page through the proxy.

#### WP-30 Multi-user server semantics · Phase 9 · L

- **Why:** all users share one intercept queue and one history; proxy traffic is not linked to any user; proxy auth is
  one shared plaintext credential, with no brute-force limit. What the code does today:
  - `ProxyConfig.auth` is one `ProxyAuth` (username and password, or a password file). `Proxy-Authorization` is compared
    with one expected value (`authorised` in `bosun-proxy/src/server.rs`), constant time, with no limit on failures.
  - API users and tokens live in the app database (`users`, `api_tokens`; `TokenScope` is `Read` or `Full`). The
    proxy knows none of that.
  - `flows` (project database) has no user column. Tools record a `FlowSource` but not who started them.
  - One `InterceptController` serves the whole engine: one setting, one queue, and any tester can decide any item.
  - The API already has a failed-login limit; the proxy has nothing like it.
- **Decisions (all four decided by the owner on 2026-12-17: items 1 and 2 by name, items 3 and 4 by accepting the recommendation):**
  1. *The shared `proxy.auth` (decided).* Keep it working as a "service" credential (traffic from it is attributed to no user),
     and say so in the docs; do not remove it, because `bosun run`, containers and existing setups use it.
  2. *Intercept model (decided).* Per-user: a request is held only for the user whose proxy credential sent it, only that user
     or an admin can decide it, and each user has their own intercept switch and filters. Traffic with no user (the
     service credential, `allow_clients`) goes to a shared queue any tester can act on. The alternative, one shared
     queue where an item is claimed by whoever opens it, is simpler but lets two people fight over one browser's
     traffic.
  3. *How a flow names its user.* A username string (`flows.owner`), not the user id: a project file can be opened on
     another server, where ids mean nothing. A deleted user's flows keep the name.
  4. *Roles.* A proxy credential needs the tester role or above, checked on every new connection, so a demotion or a
     deleted account takes effect at once. Viewers cannot use the proxy.
- **Design:**
  - *Credential:* a new token scope `proxy` (`TokenScope::Proxy`), valid only at the proxy listener and refused by the
    API. The proxy sends `Proxy-Authorization: Basic user:token`; the proxy looks the token up by its hash (the same
    `token_hash` the API uses) through a small `ProxyAuthenticator` trait that `bosun-proxy` defines and the engine
    implements over the app database, so the proxy crate does not learn about users. Positive lookups are cached for a
    few seconds only, so a revoked token stops working almost at once. Tokens are shown once and stored hashed, like API
    tokens, with an expiry.
  - *Attribution:* a new project migration adds `flows.owner TEXT` (nullable; never edit existing migrations). The
    proxy records the authenticated username; Repeater, Intruder, scans, crawls and imports record the API caller.
    History gets an `owner:` field in the query language, a column that can be shown and a filter in the UI, and the API
    a query parameter and the `owner` in the flow JSON (OpenAPI, `bosun-client`).
  - *Intercept:* `InterceptController` keeps one queue but each item and setting carries an owner. `list` and `get`
    show a user their own and the shared items (an admin sees all, each marked with its owner); `resolve` refuses
    anyone else with 403. Events carry the owner so the UI of another user does not show the item. Settings
    (`intercept`, response filter) become per user, kept in user preferences or a new table; the shared queue uses the
    project's existing setting.
  - *Brute force:* failed proxy authentication is counted per client address, with the same limiter and settings style
    as the API's: after a burst of failures the address gets 407 without a lookup for a growing pause. Failures are
    audited as one summary entry per address per minute, not one per attempt, so a guesser cannot flood the log. The
    existing constant-time comparison stays for the service credential.
  - *Surfaces:* `POST /tokens` accepts the `proxy` scope (the UI creates one under Settings, Account, shows the proxy
    address, username and token once, and offers the browser setup line); a `bosun token create --scope proxy` command;
    audit entries for creating and revoking proxy tokens (already the rule for tokens).
  - *Wire note for the docs and threat model:* Basic credentials cross the network in clear to an HTTP proxy. On loopback
    that is fine; for a proxy on a LAN, the docs recommend a trusted network or an SSH or VPN tunnel. TLS to the proxy
    itself is out of scope for this package.
- **Slices, one pull request each:**
  1. `TokenScope::Proxy`, `ProxyAuthenticator`, per-user proxy credentials, failed-auth limiter and its audit summary;
     the service credential unchanged. Done when two users' tokens both work, a revoked or demoted user is refused, and
     repeated wrong tokens are throttled.
  2. `flows.owner`: migration, recording from the proxy and the tools, the query field, column, filter and API field.
     Done when History filters by user and Repeater sends carry the caller.
  3. Per-user intercept (queue, settings, events, 403 for other users, admin view, shared queue for unattributed
     traffic) and its UI. Done when two users on one server each hold and forward only their own traffic.
  4. Settings UI for proxy tokens, CLI, docs (`docs/site`, `docs/architecture.md`), threat model, example config.
- **Tests:** proxy integration tests with two credentials, a revoked token, a demoted user, the service credential and
  the limiter (including that failures from one address do not throttle another); store tests for the migration on an
  existing project file; API tests for the 403 and the admin view; an e2e case with two accounts intercepting at once;
  a regression test that a `proxy` token is refused by every API route.
- **Done when:** two users on one server each have their own proxy credential, see their own intercept queue, and the
  history shows who sent each request.

#### WP-64 Teams: OIDC, per-project permissions, collaboration · Phase 9 · L

- **Why:** WP-30 gives each user their own proxy credential, intercept queue and flow attribution. A team still cannot
  share a server safely: any tester can open, export or delete any project, and nothing says who may see what. What the
  code does today:
  - *OIDC is already there* (`bosun-api/src/sso.rs`: authorisation code with PKCE, an edge-proxy mode, an explicit
    `email_roles` allow-list that sets a global role). What is missing is not sign-in but who may do what in which
    project.
  - Roles are global (`Viewer`, `Tester`, `Admin`). Projects are files in the data directory with no owner or members.
  - The engine has **one open project at a time**: `projects::Manager.current` is process-wide, and so are the proxy
    listener, the scope, the intercept state and the event stream. Opening another project switches it for everyone
    (the `reload` event tells the UI).
  - The event stream (WP-17) has sequence numbers and resume, and sends every event to every connected client.
- **The central decision (decided by the owner on 2026-12-17: Option A):**
  - *Option A, chosen:* keep one open project per engine, and add membership. A project has members with a project
    role; only members see its data; a non-member who is signed in sees the project list (filtered to what they may
    open) and their account, and gets 403 on project data. Switching the open project is for the project's owner or an
    admin, and every connected client gets a `project.switching` event first. Teams that need two projects at once run
    two engines (a second container). This is a few pull requests.
  - *Option B:* several projects open at once, each with its own proxy listener, scope, intercept and event stream.
    That rewrites `AppState` and every handler that reads "the current project", and the proxy has to route by
    listener. It is a package of its own (call it WP-64b) and should only start if Option A proves too limiting.
- **Other decisions (decided by the owner on 2026-12-17 by accepting the recommendations):**
  1. *Project roles.* `viewer`, `tester`, `owner`, per project; the effective role is the lower of the global role and
     the project role; a global admin is treated as owner everywhere and is audited when acting on a project they are
     not a member of.
  2. *Who may create a project.* Any tester; the creator becomes its owner. Existing projects (no members yet) are
     owned by the admin who first opens them after the upgrade, and the migration is written so that nothing is
     visible to more people than before.
  3. *SSO.* Keep `email_roles` for the global role. Group-to-project mapping from an ID-token claim is a later slice:
     claims differ between providers, and a wrong mapping grants access, so it needs its own tests.
  4. *Shared or per-user state.* Repeater tabs and UI layouts stay per user (layouts already are); scope, rules,
     findings, notes and tags are the project's and shared. Scope and rule changes by anyone with the tester role stay
     audited with the user's name (WP-30 attribution).
- **Design:**
  - *Storage:* an app-database migration adds `project_members(project, user_id, role)`; the project name is the key
    (the same name the file has), with a row-per-member, never a list in a column. Deleting or renaming a project moves
    or removes its rows in the same transaction as the file operation.
  - *Enforcement:* one new check, `caller.require_project(role)`, the project-scoped sibling of `caller.require`.
    Because there are hundreds of handlers, enforce it centrally: a layer that classifies every route as `account`,
    `server` (admin only) or `project data`, and applies the membership check to the last group. A test walks the
    OpenAPI route list and fails when a route is not classified, so a new endpoint cannot ship unchecked. Audit
    entries for member changes, ownership changes and every refused access to a project's data.
  - *Live collaboration:* events carry the project; the stream is filtered by membership; `GET /presence` and
    `presence` events list who is connected (user and what panel, nothing from target traffic); items another user
    changed arrive over the stream, so History, Findings and the scope chip update without a reload. Project switches
    announce first (`project.switching`), then reload.
  - *Proxy and tools:* proxy tokens (WP-30) work for the open project only; a token of a non-member is refused at the
    proxy. Scans and crawls belong to the user who started them; others on the project may read them; only the starter
    or an owner may stop them.
  - *Surfaces:* a Members section in the project's settings (owner and admin), the project list marks the open one
    and your role, `bosun project members` in the CLI, the API in OpenAPI and `bosun-client`, docs and threat model
    (the new trust boundary: members of one project must not learn of other projects, including their names).
- **Slices, one pull request each (Option A):**
  1. Membership table, `require_project`, the central route classification with its completeness test, the filtered
     project list, and the admin-owns-legacy-projects migration. Done when a non-member gets 403 on every
     project-data route and cannot see the project in the list.
  2. Members API, CLI and UI; owner-only switching with `project.switching`; audit entries.
  3. Event filtering by membership, presence, and live updates of the shared views.
  4. SSO group mapping (if wanted), docs, threat model, example config, and a hand-run with a real identity provider
     (the owner; there is no provider in CI).
- **Tests:** store tests for the migration on a database from the previous release; API tests for each role against
  each route class, including the completeness test; an events test that a non-member receives nothing from the open
  project, including after a membership is removed (the connection must be filtered at once, not at reconnect); an
  e2e case with two browsers (two accounts) where one sees the other's finding appear; the existing SSO tests stay.
- **Done when:** two users on one server see each other's work live, and a user who is not a member cannot open the
  project or read anything from it.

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

- **Why:** a growing share of sites answer HTTP/3 (QUIC), and Burp and mitmproxy handle it (`docs/competitive-analysis.md`).
  Today Bosun speaks HTTP/1.1, HTTP/2 and WebSocket only. The state of play, from reading the proxy:
  - Explicit-proxy browsers never send HTTP/3 through the proxy: `CONNECT` tunnels TCP only, so they stay on HTTP/2.
    QUIC reaches the proxy only through a UDP listener (transparent or reverse mode) or MASQUE (`CONNECT-UDP`,
    RFC 9298), which browsers barely support. So "client side" means a UDP listener, not the main listener.
  - Nothing strips or rewrites `Alt-Svc` on responses. A browser that learns `h3` from a proxied response can try
    QUIC around the proxy wherever UDP is not blocked, and then its traffic is not recorded.
  - Upstream, the proxy and the tool engine pick HTTP/1.1 or HTTP/2 by ALPN (`upstream.rs`, `UpstreamVersions`); the
    raw engine (`bosun-http`) writes its own HTTP/2 frames. History stores every message as HTTP/1.1 text with the
    version token `HTTP/2` (`bosun-model/src/raw.rs`), and HTTP/3 needs the same treatment.
- **Decisions (all four decided by the owner on 2026-12-17: items 1 and 3 by name, items 2 and 4 by accepting the recommendation):**
  1. *Crates (decided).* The rustls-based QUIC stack was approved in general (2026-12-03), and on 2026-12-17 the owner approved by name: `quinn` (with its rustls and
     `ring` provider, to match `rustls` 0.23 in `Cargo.toml`), `h3` and `h3-quinn`. `h3` is 0.0.x, so its API moves;
     pin exact versions, check `cargo deny` (licences, advisories) and the footprint budget before the first commit.
  2. *Client-side entry.* A UDP listener in reverse and transparent modes (WP-78), terminating QUIC with a forged
     certificate. MASQUE is out of scope for now.
  3. *Alt-Svc (decided).* Strip `Alt-Svc` from proxied responses by default (setting `proxy.strip_alt_svc`, on), so a browser
     stays on a path Bosun sees. Off only when the person turns it off.
  4. *Upstream HTTP/3 from the proxy.* Opt-in per host (`proxy.http3_hosts`, a restart-only config list like
     `legacy_tls_hosts`), not automatic discovery from `Alt-Svc`; discovery can follow once it has proved stable.
- **Design:**
  - *Upstream client* (new module in `bosun-http`, used by the Repeater first): a QUIC connection to the address
    `Gate::check` pinned (UDP this time), ALPN `h3`, the same TLS verification, SNI and client-certificate rules as
    TCP, the key log (WP-78) on the QUIC TLS session, 0-RTT never used (replay risk). Requests are well-formed only:
    `h3` does not write malformed frames, and that limit goes in the docs.
  - *Version handling:* `http_version` becomes `HTTP/3`; `raw.rs` parses and prints it like `HTTP/2`; the flow, the
    Logger and the viewer show it. Timings add the QUIC handshake in place of TCP connect plus TLS.
  - *Proxy upstream:* for hosts in `proxy.http3_hosts`, forward over HTTP/3 through the same request pipeline; a
    failure to connect over UDP falls back to TCP (HTTP/2) and is noted on the flow.
  - *Proxy client side:* a UDP listener (`quinn` endpoint) with a certificate from `bosun-ca` for the SNI host,
    ALPN `h3`, each request handed to the same handler as HTTP/2 (scope, rules, intercept, recording) through a small
    adapter from `h3` request and response types. Intercept holds the request exactly as for HTTP/2.
  - *Limits and security (add to `docs/threat-model.md`):* UDP is open to spoofed sources, so use QUIC address
    validation (retry) and cap handshakes, connections per source, streams per connection and bytes in flight, all
    against the memory budget (WP-05); no connection migration; idle timeouts as for TCP. Every upstream send still goes
    through `Gate::check` and the self-loop guard (`LoopGuard`), now for UDP addresses too. New listeners follow the
    listener rules of WP-78 (explicit bind address, audit entry when started or stopped).
- **Slices, one pull request each:**
  1. **Done (branch `wp-74-http3-upstream`).** Upstream client in `bosun-http` with the `HTTP/3` version token, a Repeater "HTTP/3" option, the `bosun-client`
     and CLI flag, and an HTTP/3 test server in `bosun-testbed`. Done when a Repeater send reaches an HTTP/3-only
     test server and is recorded as `HTTP/3`; an out-of-scope target is refused.
  2. **Done (same branch).** `proxy.strip_alt_svc` (default on) and `proxy.http3_hosts` (proxy upstream over HTTP/3 with TCP fallback).
     Done when a browser-style request through the proxy to an HTTP/3-only host is recorded, and `Alt-Svc` is gone
     from what the client sees.
  3. **Done (same branch; e2e drives a real Chromium over QUIC).** The UDP client-side listener in reverse and transparent modes, then the UI form in the Listeners page. Done when
     an HTTP/3 client (a test client built on the same crates) through the listener is recorded and can be intercepted.
  4. **Docs and footprint done (same branch); owner's real-browser check left.** Release binary +2.3 MB (39.07 to 41.36 MB, about 6%), idle RSS unchanged (25.0 MB); the image
     baseline (40 MB, budget 60) is for CI to re-measure. Docs: `docs/site`, architecture, threat model, dependencies.
     Owner's check: a real-browser check (Chrome with `--origin-to-force-quic-on` against the testbed, since a normal Chrome will not use QUIC through the
     proxy).
- **Tests:** unit tests for the version token in `raw.rs` and for the Alt-Svc rewrite; integration tests against the
  testbed's HTTP/3 server (success, certificate refusal, UDP blocked so TCP fallback, scope refusal); a limits test (too
  many handshakes from one source are refused); an e2e case showing an HTTP/3 flow in History with its version.
  The wire formats are parsed by the libraries, so no new fuzz target unless we write our own frame code (we do not).
- **Done when:** a browser using HTTP/3 through the proxy is recorded, and an upstream HTTP/3-only test server is
  reachable.

### UI

#### UI leftovers

- From `docs/ui-overhaul-plan.md`: the rail clips "Organizer" at 900 px height (an e2e test finds every button
  reachable, so look first). The `ErrorState` question for AuthMatrix, Spider and Discover is decided (no). The split of
  `ui.spec.ts` is done; the new e2e files `listeners.spec.ts` and `vault-list.spec.ts` start their own engine, as
  `plugins.spec.ts` does. Owner: the UI-0 baseline and a look in a browser.
- Later candidates from the same plan (section 9) are in the "Next" list, item 12.

---

## Open feature items by milestone

Everything else in M1 to M8 is done and recorded in `docs/releases.md`.

- **M1 Proxy:** HTTP/3 for the client side and upstream (WP-74).
- **M5 Active scanning:** the small leftovers of WP-56 (recorded browser logins and `session_macro` are done).
- **M6 OAST:** Lookout live run and image publishing (WP-58, deferred).
- **M7 Plugins:** SDKs for other languages (WP-62, by choice not started).
- **M8 Teams, containers, engines and the TUI:** multi-user semantics and teams (WP-30, WP-64); the in-container
  browser (WP-65); Lightpanda and a note on Servo (WP-66); `bosun-tui` (WP-67); the rest of the proxy modes (WP-78).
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
