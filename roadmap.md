# Roadmap

The plan for Bosun: a free, Rust-based replacement for Burp Suite Professional and OWASP ZAP, for
homelabbers, hobbyists and individual security testers. This file holds all planned work. The implementation
strategy (phases, and work packages WP-01 to WP-90) sets the order; the milestone checklists list the features.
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

## Where we are (updated 2026-12-03): resume here

### Starting point for the next session

- **UI overhaul, round 2 (2026-12-07): merged to `main` in PR #75 (2026-12-07), not yet in a release.** What was built is
  recorded in `docs/releases.md` ("UI overhaul, round 2"); what is left is in `docs/ui-overhaul-plan.md` ("Progress"):
  the owner's UI-0 baseline (task times and "before" screenshots) and a look at the new UI in a browser, `ErrorState`
  in the few panels that still only show an inline error, the split of `e2e/tests/ui.spec.ts`, then commit in pieces,
  `scripts/preflight.sh --full`, and open the PR(s) once the owner confirms.

- **Latest (2026-12-04): PR #68 (`portable-run-plugins`: WP-88/89/90, WP-61, the scanner-drop fix and the
  dependency review) and PR #69 (WP-62, below) are both merged.** Pick up in this order:
  1. **WP-62 is done and merged (PR #69, 2026-12-04). Its slices:** the contract crate
     `bosun-plugin-api` (eight hooks after the third slice: `passive_check`, `payload_generate`, `payload_process`, `message_edit`,
     `message_view`, `context_action`), the Rust SDK in `sdk/rust` (outside the workspace, because its glue needs
     `unsafe`), three example plugins in `sdk/examples` (every hook has one, with a test in
     `crates/bosun-plugin/tests/examples.rs`), `Plugin::hook` (typed calls), `passive_check` wired into the engine
     (`bosun-api/src/plugin_hooks.rs`, through `bosun_scan::ExtraChecks`; issues get the rule `plugin:<name>`), and
     `docs/site/plugins.md` rewritten. CI and `rust-toolchain.toml` now install `wasm32-unknown-unknown` (the tests
     skip locally without it and fail when `CI` is set). **Second slice (2026-12-04):** the five other hooks are used by the tools:
     Intruder (`payload_generate` as a payload source, `payload_process` as a processing step, both resolved by
     `plugin_hooks::expand_sets` before the plan is built; capped at 20,000 plugin calls a request), the routes
     `/plugins/view`, `/plugins/edit` and `/plugins/action` (client methods, OpenAPI, tests), the manifest `actions`
     list, and the web UI (History menu "Plugins", a views block in the flow viewer, "Edit with a plugin…" in the
     Repeater, plugin options in Intruder). **Third slice (2026-12-04): WP-62 is done.** `EngineNet`
     (`plugin_hooks.rs`) sends a plugin's `http` requests through the Repeater's engine (gate asked twice, hop headers
     dropped, not recorded as flows); `active_check` (route `/plugins/scan`, History menu "Scan with …", example
     `exposed-files`); `ui_panel` (route `/plugins/panel`, manifest `panels`, a "Plugins" tab that draws the HTML in a
     `sandbox=""` iframe, example in `message-tools`); `docs/site/plugin-sdk.md`; the threat model's Hooks section
     (sending, routes, panels); `e2e/tests/plugins.spec.ts` (7 tests: Settings approval, views, menu action, Repeater
     edit, panel, scan, Intruder). Not done, by choice: scripts in panels with a message channel to the plugin (a
     panel is static markup today); an instance pool (measure first); SDKs for other languages. Decide before more hooks: whether a hook's per-call cost needs an instance pool (see item 2). Checked before the merge: `scripts/preflight.sh --full` (all tests, 80 e2e), the `plugin_package` and `intruder_plan` fuzz targets (30 s each, no crash), and CI on the PR (53 of 55 passed, 2 skipped by design). Not run: macOS and Windows platform checks.
  2. **WP-61 loose ends** (small; the `plugin_package` fuzz run and the Settings, Plugins e2e test are done); a CLI
     command for the plugin endpoints (the client methods exist: `plugins`, `plugins_trust`, `plugins_reload`,
     `plugins_approve`); `Plugin::call` makes a fresh instance each time, so measure the per-call cost before hooks
     run on every flow and add an instance pool or a cached pre-instantiated module if it matters; a per-plugin
     memory budget counted against WP-05.
  3. **WP-88/89/90 loose ends:** the `bosun run` step in `platforms.yml` has not run on macOS or Windows; run
     Actions, Platform checks, on the PR branch and fix what it finds. Still the owner's: the Windows install-script
     test and the screen-reader pass.
  4. **Dependency follow-ups** (full review in `docs/dependencies.md`): replace `openidconnect`/`oauth2` with a
     hand-written code flow plus a JWT library only if the old stack (rand 0.8, thiserror 1, base64 0.22, `rsa`) starts
     to hurt; move `rsa` to 0.10 when stable (then drop the pinned older RustCrypto crates in `bosun-oast`); update
     `serde-saphyr` when 3.0 is released. The `rsa` advisory ignore in `deny.toml` now says `bosun-oast` does a
     private-key OAEP decrypt; revisit when `rsa` ships a fix.
  5. Then the rest of the list below (WP-22 updater, WP-74, WP-86 and so on). Assay is on hold (owner).
- **Branch:** `main` holds everything through batch 6 (PR #59, merged 2026-12-02). `batch-7` combines the finished work of WP-84, WP-83, WP-46, WP-58 and WP-73 (not pushed, no PR). Five old worktrees under `.claude/worktrees/` hold only superseded staged drafts and are waiting for the owner to say they can go. The vendored `legacy-tls-vendored` feature (SSLv3, RC4, 3DES; branch `wp-46-vendored`, on top of `batch-7`) is done. **Resume with: the owner reviews `batch-7` and `wp-46-vendored`, then the next work package (the WP-58 staging run is deferred, see above).**
- **Batches so far:** 1 (WP-54/56 queue, WP-82, WP-58 Lookout crate, WP-72 harness, WP-70 first pages), 2 (WP-59 OAST,
  WP-85 tracker export, WP-53 crawler, WP-55 leftovers), 3 (interactsh against a real server, e2e fixes), 4 (browser
  crawl routes and recorded flows, OAuth JSON token requests, WP-21 `bosun install-browser`, the `interactsh-live` and
  `seccomp-browser` CI jobs). What each left is in its index row.
- **Deferred (owner, 2026-12-02):** the live Let's Encrypt staging run of WP-58 / Lookout. The code and tests stay; only the real-world run waits until the owner has a VPS (a home port-forward and a Cloudflare Tunnel were ruled out: delegation needs a public IP answering UDP and TCP port 53, which a tunnel cannot carry). Ordinary OAST use needs no Lookout: the interactsh client works against public servers. Plan when picked up: delegate `oast.haxlabs.xyz` (the records are prepared in the `CloudflareDNS-as-Code` repo, local branch `dns/add-oast-delegation-haxlabs`, not pushed: `NS oast -> ns-oast.haxlabs.xyz.` and a DNS-only `A ns-oast`, whose IP must become the VPS's), run Lookout on the VPS with the staging directory, add NS and SOA answers at the apex first, then switch to the production CA.
- **Not built yet, in rough order of value:** WP-19 and WP-22 (desktop shell and packaging), WP-30/64 (multi-user), WP-65 to
  WP-67, WP-74, WP-78, WP-86. WP-88 to WP-90 (use without system changes) are built. WP-21 is built apart from a real macOS and Windows download run.
- **Waiting on the owner (blocks work):** create the repo secret `ADVISORY_SIGNING_KEY` (tag builds fail without it); pick
  where the docs site is published (WP-70: decided, GitHub Pages; the repo is public, so the free plan allows it; the publish workflow is still to write); the decisions listed under "Decisions waiting for the owner" below (all five are now decided).

### How we work: batches

Work goes in batches of work packages that touch different files, run in parallel, then merged together.

1. **Pick the batch from the index.** Choose packages that don't share files. Packages that share the scan API or
   UI (WP-54 and WP-56) go to one agent. New crates and docs make good parallel work.
2. **One agent per package, each in its own worktree and branch.** The brief names the WP, points at this file and
   `CLAUDE.md`, and says: follow the security rules, add tests, no new dependencies (report the need instead), do
   not push or open a PR, commit on the worktree branch, update `roadmap.md` and `docs/releases.md` for what landed,
   and report what is done and what is left.
3. **Merge in order into the phase branch**, usually the one that changes shared code first. Expect conflicts in
   `roadmap.md` (the branches start from an older base, so stale index rows reappear: keep the newer state), in
   `web/src/lib/panelids.ts` and `panels.ts` (keep every panel), and in `fuzz/Cargo.toml` and the CI fuzz matrix
   (keep every target).
4. **Check the merged tree**, not just each branch: clippy, `cargo test`, `npm run check` and `npm run build`, the
   docs build, then e2e and the fuzzers where a batch changed them.
5. **One PR per phase** (as before), after the owner confirms. Agent reports are claims until checked: the code and
   the tests are the evidence.


- **Finished work** (the work packages, milestone items and what each phase delivered) is in `docs/releases.md`.
  This file lists only what is still to do.
- **Code:** on `main`: Phases 0 to 2, Phase 3 track A (the manual tools: Repeater, Decoder, Comparer,
  passive scanner, issues and reports), and early work from Phases 4 to 6 (Intruder, the history query language, the
  sequencer, active checks, content discovery, technology fingerprints). **v0.2.0 is released (2026-11-28)**, with
  signed binaries for six targets, a multi-arch image, an SBOM and checksums (`docs/releases-verify.md`). It shipped
  without the desktop shell, the docs site and the browser download (see "Next"). `bosun-desktop` still needs the
  platform webview libraries to build, so CI builds it on Linux only. Phase 6 work since v0.2 is on `phase-6-scanning`
  (see above), not yet on `main`.
- **Repo:** `MacLeodTech/Bosun` is **public**. `main` has branch protection with required status checks. CI runs on
  GitHub-hosted runners only (`ubuntu-latest`, plus `windows-latest` for the test job; the macOS test job is paused, see Housekeeping); never the homelab self-hosted
  pools for this repo, and no `RUNNER` variable. Every PR so far has gone in as one branch per phase. Open: PR #46
  (`build-size`, trims dev debug info; needs a merge of `main`).
- **Gates:** the Phase 1 and Phase 2 security reviews are done. The Phase 2 review found nothing to fix; its one note
  (an imported project's scope can carry `allow_private` rules) is by design and in `docs/threat-model.md`.
- **Open follow-ups from Phase 2:** the footprint baselines in `footprint-budgets.json` (idle 21.7 MB, image 40.0 MB; budgets 50 and 60)
  came from a dev machine. Compare them with the first numbers the CI `footprint` job prints on GitHub's runners and
  adjust. Consider a Dependabot group for `github/codeql-action/*`, because `init`, `analyze` and `upload-sarif`
  must be the same version and Dependabot opens them as three PRs.
- **UI restructure merged (PR #25, 2026-11-25):** the Windows session's `ui-phase0` work is on `main`. `web/` is free
  again. The plan and what was built are in `docs/ui-ux-upgrade-plan.md`. It is a dockable workspace (own dock
  engine, saved layouts, browser pop-out windows), a strict type scale and colour tokens, a shortcut map and help
  overlay, a command registry and palette, context menus, drag and drop, multi-select, a filter bar, a shared
  message viewer (tokeniser, pretty-print, windowed code view, diff) and an accessibility audit in the e2e suite.
  **To add a tool page:** add its id to `web/src/lib/panelids.ts`, an entry in `web/src/lib/panels.ts`, and register
  its commands with `commands.register([...])` (see `builtin.ts`). Do not add a page to `App.svelte`.
  Items left out of PR #25 are under "UI follow-ups" below.
- **Desktop (2026-12-03, branch `wp-19-22-desktop`, not pushed):** WP-19 is done (see `docs/releases.md`) and WP-22 is
  done as far as it can go without the owner's accounts and approvals (list under WP-22). Resume with: the owner reads
  it, approves or refuses `tauri-cli`, then a `workflow_dispatch` test run of `release.yml` shows whether the bundles build.
- **Released (2026-11-28):** WP-69 and most of WP-24 landed in PRs #47 to #49; `v0.2.0-rc.1` and `v0.2.0` ran the
  workflow end to end. Left of WP-24: run the Podman job and Quadlet unit on a real runner and VM, and check compose
  under `podman compose`.
- **Next, in order** (see the phase plan below):
  1. **Carried over from v0.2** (the gate named them, the tag went without them): WP-70 (docs site: first pages done, publishing left), WP-21 (built: the CLI download, the settings row and updates; only a real macOS and Windows download run is left), the macOS test job (Housekeeping), and then WP-22 (packaging) and WP-18 if still wanted. Confirm that the
     v0.2 security review (security review 3) was done and recorded; I found no record of it.
  2. **Owner tasks:** look up the pending BOSUN Class 9 filing (serial 98940487); an Apple Developer account; decide
     whether WP-18 (WinUI 3) is still wanted now that Tauri runs on Windows.
  3. **Phase 4 (v0.3):** the hold on new scanner work (WP-54 to WP-57) is over now v0.2 has shipped. First WP-47 (rest
     of Intruder) and WP-33. Order within a phase is by value: WP-54 gates the most (WP-55 to WP-57, WP-59, WP-63,
     WP-72, WP-83).
- **UI follow-ups (from PR #25; owner: the Linux session unless noted):**
  1. **Scanner and Intruder panels** when WP-47 and WP-49 land: reuse the shared viewer (`MessageView`, `CodeView`,
     `DiffView`). The Decoder and Comparer panels are on `main` (PR #26).
  2. **axe-core scan (WP-73):** done (2026-12-02), see WP-73.
  3. **Screen-reader pass** (NVDA, VoiceOver or Orca) on the dock, tabs, menus and table: needs a person.
  4. **Desktop pop-out and shortcuts.** Pop-out windows work in the browser only; the page cannot tell it is in the
     desktop shell. `Alt+1..9` and `Ctrl+Alt+I` replace `Ctrl+1..9` and `Ctrl+Shift+I`, which browsers reserve.
- **Batch 9 (PR #63), then `wp-29-leftovers` (2026-12-03):** WP-70 publishing workflow, WP-71 migration guide, WP-83 leftovers and stage 0, WP-78 reverse mode and key log, WP-29 encrypted projects (leftovers closed on the branch: sealed text fields, decrypt, e2e). Owner decisions (2026-12-02): WP-29 keeps passphrase-only key wrapping and no body search inside encrypted projects; WP-83 keeps the narrowed `WAITFOR DELAY '0:0:N'` rule (N up to 2); build caching starts with the dev-profile change only (sccache and mold wait). Owner step left: enable Pages (Settings > Pages > Source: GitHub Actions).
- **Decided (owner, 2026-12-03):** new dependencies approved for WP-61/62 (`wasmtime`, then changed to `wasmi` by the owner, see WP-61), WP-74 (HTTP/3 stack) and the desktop updater (`tauri-plugin-updater`; `tauri-cli` as a build tool). WP-86 proposal: remote and local endpoints both allowed; helpers in the order explain-response, check drafting, test ideas; a per-project call cap in the first slice. Signing accounts (Apple, Windows) are not a concern for now.
- **Decided (owner, 2026-12-02):**
  - Feed and release signing stays as it is (cosign for releases, the existing key for the advisory feed); no minisign-format signatures, so no BLAKE2b dependency.
  - The docs site is published on GitHub Pages (WP-70). The repo is public, so Pages is available on the free plan; the publish workflow is still to write.
  - WP-78: per-OS local capture first, not WireGuard. Reverse mode and the TLS key log can still go first.
  - WP-86: scope it now. A proposal doc (what it does, what data leaves the machine, cost) comes before any code: `docs/proposals/ai-assistance.md`.
  - WP-18 (WinUI 3) is dropped: the Tauri shell covers Windows.
- **Decided (2026-11-23):** the product keeps the name Bosun. Published artefacts use distinct names: the crates.io
  crate is `bosun-dast` (the installed binary stays `bosun`), and any npm package goes under the `@macleodtech` scope.
  Windows code signing is deferred; unsigned builds ship until then. The name check found a medium risk: a pending
  Class 9 filing for BOSUN (Bosun Technology Limited, Jan 2025, serial 98940487) to look up on TSDR before v0.2.

---

## Implementation strategy

All remaining work, from the 2026-11-23 codebase review and from the milestones, is in **work packages WP-01 to
WP-90**. The phase plan below sets the order. Work package numbers are stable identifiers, not the order. The
milestone sections further down are the feature checklists; every open item there names the package that
delivers it.

Sizes: **S** is about a session, **M** a few sessions, **L** should be split into several pull requests.

### How the phases work

- Phases run in order. Within a phase, the tracks can run in parallel (separate Claude sessions on separate
  branches) as long as each package's dependencies in the index are done.
- Each phase ends at a **gate**: its exit criteria, plus a security review. The review updates the threat model,
  checks every new endpoint for its role check and audit entries, and needs `cargo deny`, Trivy and CodeQL clean.
  From Phase 3 on, every gate is a tagged release.
- **Owner tasks** are things only the owner can do (accounts, purchases, decisions). They are listed per phase.

### Phase plan

**Phases 0 to 2: done** (repository and CI, hardening, foundation). See `docs/releases.md` for what each delivered.

**Phase 3: manual tools and the front ends. Release v0.2, the first public preview.**
- Track A, M2 tools: WP-41 (finish), then WP-43 and WP-45. Also WP-38, the M1
  follow-ups.
- Track B, server and CLI: WP-23, then WP-24; WP-25; WP-26.
- Track C, desktop: WP-20 and WP-21, then WP-18 and WP-19, then WP-22.
- Track D, release: WP-69, WP-70 (the first pages).
- Owner: look up the pending BOSUN Class 9 filing before v0.2; an Apple Developer account. Windows signing is deferred.
- Gate: v0.2 for Windows, macOS and Linux; Docker and Podman images; the CLI; security review 3.

**Phase 4: Intruder, Sequencer and performance. Release v0.3.**
- WP-47, WP-48, WP-49, WP-27, WP-28, WP-32, WP-33. WP-46 (optional) is done.
- From the gap analysis: WP-75 (history query language), WP-76 (Map Local, Map Remote, throttling), WP-79 (gRPC,
  Protobuf, GraphQL).
- Gate: footprint budgets green on storage v2; the WP-27 and WP-28 benchmarks recorded here.

**Phase 5: passive scanning and reports. Release v0.4.**
- WP-49, then WP-50 and WP-51; WP-29; WP-73, then WP-80.

**Phase 6: active scanning. Release v0.5.**
- WP-52, WP-68, WP-53, then WP-54 (with the testbed), then WP-55 and WP-56, then WP-57; WP-72.
- From the gap analysis: WP-82 (fingerprints and known-vulnerable components). WP-81 is done.

**Phase 7: OAST and imports. Release v0.6.**
- WP-58, then WP-59; WP-60; WP-85.
- No-system-change use (owner, 2026-12-03): WP-88 and WP-89, then WP-90. Ahead of the rest of phase 9: they decide how a new user first meets Bosun.

**Phase 8: plugins and advanced checks. Release v0.7.**
- WP-61, then WP-62; WP-63; WP-83 and WP-84.

**Phase 9: teams, more front ends and 1.0.**
- WP-30, then WP-64; WP-65, WP-66, WP-67, WP-71, WP-74; WP-78 and WP-86.
- Gate for 1.0: the docs complete, the migration guide, scanner benchmarks published, and an external security
  review (the owner decides whether to commission one).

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
- **UI** stays under the strict CSP. New screens show up in the WinUI and Tauri apps through their webviews without
  extra work; only native-only screens need shell work.
- **New server binaries**, such as Lookout, reuse the Docker and Podman pipeline (WP-24) and the server-mode
  features (WP-23).
- **Signed artifacts** (plugins, check feeds, desktop updates) use the signing set up in WP-22 and WP-69.
- **Tests:** UI flows get a Playwright test (WP-36), and every new parser gets a fuzz target.

### Handing a work package to Claude

Use a prompt like: *"Implement WP-07 from roadmap.md. Read CLAUDE.md and docs/threat-model.md first. Work on a
branch named `wp-07-session-lifecycle`. Stop and ask before anything the package marks as a decision."*

For packages from Phase 5 on, the descriptions are shorter. Ask first: *"Expand WP-54 into a detailed brief: why,
design, tasks, tests, done-when, and how to split it into pull requests. Update roadmap.md with it, then stop."*
Review that brief, then hand over the implementation.

These rules apply to every package:

- Work on one branch per phase and open one pull request per phase, so CI runs once on verified work. Don't commit to `main`.
- `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and for UI changes `npm run check` and
  `npm run build` all pass. Every bug fixed gets a regression test.
- Follow CLAUDE.md: `unsafe` stays forbidden, CSP rules, every handler calls `caller.require`, audit entries for
  changes to scope, rules, accounts and tokens. Use the platform contracts above.
- Update `docs/threat-model.md`, `docs/architecture.md`, `README.md` and the example configs when behaviour changes.
- When a package lands, move its details (with a short "Done" note) and its ticked milestone items to
  `docs/releases.md`, and remove its row from the index above. Packages still listed here are open.

### Index (in phase order)

Open work packages only. Finished ones (WP-01 to WP-17, WP-19, WP-23, WP-25, WP-26, WP-28, WP-32, WP-33, WP-34 to WP-37, WP-39, WP-40, WP-42, WP-43, WP-45, WP-46, WP-47, WP-48, WP-50, WP-57, WP-75, WP-77, WP-81, WP-87) are in `docs/releases.md`; their numbers stay
valid in the "Depends on" column.

| Status | WP | Title | Phase | Size | Depends on |
|---|---|---|---|---|---|
| [x] | WP-41 | Repeater | 3 | L | WP-40, WP-12, WP-13, WP-35 |
| [~] | WP-24 | Docker and Podman support (rest: run the Podman job and Quadlet unit on real runners and a VM, compose checked under `podman compose`) | 3 | M | WP-23 |
| [~] | WP-21 | Browser provisioning (all built; left: a real download and unpack run on macOS and Windows, only Linux was run for real) | 3 | M | WP-01 |
| [-] | WP-18 | Windows desktop app (WinUI 3): dropped 2026-12-02, Tauri covers Windows | 3 | L | WP-09, WP-13, WP-15 |
| [x] | WP-19 | Tauri shell on the child-process model (done 2026-12-03, see `docs/releases.md`) | 3 | M | WP-15 |
| [~] | WP-22 | Desktop packaging and updates (Linux/macOS/Windows bundles and the winget template are built unsigned; left: signing, notarisation, MSIX, auto-update, updater: `tauri-plugin-updater` approved 2026-12-03, not started; `tauri-cli` approved 2026-12-03) | 3 | L | WP-18, WP-19, WP-21 |
| [x] | WP-69 | Release workflow (done in v0.2.0; Windows signing deferred, see WP-22) | 3 | M | WP-09, WP-24 |
| [~] | WP-70 | Docs site (pages, the CI build, writing checks and a reverse-proxy walkthrough done, plugins and the plugin SDK documented; rest: publishing with each release, hosting, search) | 3 | M | WP-13 |
| [x] | WP-29 | Encrypted projects (bodies, header blocks, payloads and the text fields that carry secrets sealed under a passphrase-wrapped key; decrypt; see `docs/releases.md`) | 5 | L | WP-20, WP-27 |
| [~] | WP-73 | Accessibility and keyboard shortcuts (rest: a screen-reader pass) | 5 | M | WP-44 |
| [ ] | WP-80 | Command palette and one shared message viewer | 5 | M | WP-44, WP-73 |
| [~] | WP-53 | Browser crawler and the `BrowserEngine` trait (rest: a real-browser run on the testbed once it has script-built pages) | 6 | L | WP-01, WP-21, WP-24 |
| [~] | WP-54 | Active scan engine and the testbed (rest: checks written in WP-50's language) | 6 | L | WP-40, WP-49, WP-50 |
| [~] | WP-55 | Core active checks (rest: out-of-band variants via WP-59 including wider XXE coverage. Done: JWT key confusion and `jwk` injection, GraphQL depth and cost limits) | 6 | S | WP-54 |
| [~] | WP-56 | `bosun-auth` and the authorisation matrix (rest: recorded browser logins, token refresh calls) | 6 | M | WP-54, WP-68 |
| [ ] | WP-72 | Scanner benchmarks against ZAP (rest: run it and publish the numbers; ground truth for four of the five targets; DVWA and WebGoat logins; crAPI; the harness is untested against live containers) | 6 | M | WP-55 |
| [~] | WP-58 | Lookout, the OAST server (ACME done with an in-house client; rest: release publishing of the image, a real-VM run, NS/SOA answers; see the details) | 7 | L | WP-23, WP-24 |
| [~] | WP-59 | OAST client, payloads and checks (client crate, blind-SSRF check, testbed target, scan API, vault key, CLI flags and Scans panel done; done also: JWT `jku`/`x5u`; done also: Repeater/Intruder payloads on one shared project session, interactsh client behind a trait; interactsh crypto done (`rsa`, `aes`, `rand_core` approved); done also: `bosun oast` CLI group and the DNS rebinding probe; interactsh run against a real server done (v1.4.1) and in CI (`interactsh-live` job)) | 7 | M | WP-58, WP-41, WP-47, WP-54 |
| [x] | WP-85 | Issue tracker export (settings form, push button, `bosun issue push`, kept links, bearer and OAuth-refresh authentication, atomic push) | 7 | S | WP-49, WP-51 |
| [x] | WP-61 | Plugin host (`bosun-plugin`; loaded by the engine, trusted keys and approvals in Settings; see `docs/releases.md`) | 8 | L | WP-05, WP-10, WP-69 |
| [x] | WP-62 | Plugin SDK and hooks (done and merged, PR #69: contract, Rust SDK, examples, all eight hooks in the engine and the UI, `http` for hooks, e2e; left by choice: scripts in panels, an instance pool, other SDK languages) | 8 | L | WP-61 |
| [x] | WP-63 | Advanced checks (cache poisoning, cache deception, CL.TE and TE.CL smuggling by timing, OAuth redirect_uri, OIDC document, a race check (h2 single-packet), H2.TE and H2.CL downgrade smuggling, the TLS+h2 testbed, DOM XSS and client-side desync through the browser; all done on `batch-6`, leftovers listed in the WP-63 section) | 8 | L | WP-40, WP-53, WP-54 |
| [~] | WP-83 | SQL injection exploitation helper (opt-in; proof only: fingerprint by error, boolean and time techniques done; tamper transforms, Oracle, the SQL Server time technique, the UI e2e test, stage 0 differentials, DBMS hint ordering and a per-point request budget done; the WP-82 fingerprint as a DBMS hint (via `Options::dbms_hints`) and a trial against DVWA and Juice Shop done; left: a UI e2e test) | 8 | L | WP-55 |
| [x] | WP-84 | Scheduled scans and scan diff (schedules, timer, runs and diff, cron-style times, notifications to configured destinations, CLI and Scans panel) | 8 | M | WP-51, WP-57 |
| [ ] | WP-30 | Multi-user server semantics | 9 | L | WP-23 |
| [ ] | WP-64 | Teams: OIDC, per-project permissions, collaboration | 9 | L | WP-30, WP-16, WP-17 |
| [ ] | WP-65 | In-container browser over CDP screencast | 9 | L | WP-53, WP-24 |
| [ ] | WP-66 | Alternative browser engines | 9 | M | WP-53 |
| [ ] | WP-67 | `bosun-tui` | 9 | L | WP-14 |
| [x] | WP-71 | Migration guide from Burp and ZAP (`docs/migration.md`; revisit when import gains more formats) | 9 | S | WP-60 |
| [ ] | WP-74 | HTTP/3 | 9 | L | WP-40 |
| [~] | WP-78 | Proxy modes (reverse listener, TLS key log and per-OS local capture plans done; left: guided phone setup, a UI form for reverse listeners, key log for the tool engine; WireGuard not planned) | 9 | L | WP-32 |
| [ ] | WP-86 | Optional AI assistance | 9 | L | WP-49, WP-62 |
| [x] | WP-88 | Portable mode (`--portable` or a `bosun.portable` file; state in `bosun-data` beside the binary; see `docs/releases.md`) | 7 | S | WP-14 |
| [x] | WP-89 | `bosun run -- <cmd>`: a child process routed through the proxy, no system change (see `docs/releases.md`) | 7 | M | WP-32, WP-78 |
| [x] | WP-90 | Docs lead with the no-system-change ways in; `capture print` is the last resort (see `docs/releases.md`) | 7 | S | WP-88, WP-89 |

---

### Work package details

Open packages only; finished ones are in `docs/releases.md`.

### WP-18 to WP-26: the front ends

#### WP-18 Windows desktop app (WinUI 3) · Phase 3 · L

- **Status:** dropped by the owner on 2026-12-02; the Tauri shell (WP-19) runs on Windows. Kept below for the record.

- **Why:** the owner wants a native Windows app built on WinUI 3. WinUI 3 is written in C# or C++; Rust can't host
  WinUI 3 XAML, and calling the engine as a library would need `unsafe`. So the app is a C# shell around the engine
  as a child process.
- **Do:**
  - A new `desktop/windows/` folder: C# (.NET 8 or later), Windows App SDK, WinUI 3.
  - The shell starts the `bosun` binary in `--embedded` mode (WP-15), inside a Job Object set to kill it on close,
    reads the handshake and signs in with the ticket.
  - **Native parts:** a `NavigationView` shell, title bar, tray icon, toast notifications (for example "request
    held in intercept"), file pickers for project import and export, the first-run flow, and the project and
    settings pages (using the C# client from WP-13).
  - **Feature screens:** the existing Svelte UI in a **WebView2** control. Hardening:
    - navigation only to the engine's origin (cancel `NavigationStarting` and `NewWindowRequested` for anything
      else; open external links in the default browser only after asking);
    - `AreHostObjectsAllowed = false`, `IsWebMessageEnabled = false`;
    - developer tools and default context menus off in release builds;
    - its own user-data folder;
    - make sure the WebView2 itself never goes through the Bosun proxy.
  - Port individual screens to native WinUI only where it clearly pays off. The Svelte UI stays the one feature UI.
  - CI: build on `windows-latest`.
- **Done when:** on Windows 10 and 11, the app starts the engine, signs in without a password, shows history live,
  launches the proxied browser, and leaves no engine process behind after a crash or close.

#### WP-21 Browser provisioning · Phase 3 · M

- **Why:** bundling Chrome for Testing makes every installer about 150 MB, and system browser discovery misses
  common installs.
- **Do:**
  - Download Chrome for Testing on first use (with consent) from the official JSON endpoints, verify its SHA-256,
    store it under the data directory, and offer updates.
  - Search more locations: per-user Chrome on Windows (`%LOCALAPPDATA%`), snap and flatpak Chromium on Linux.
  - The settings page shows which browser will be used.
- **Done when:** tests cover the hash check (refuses a wrong hash) and the search order.
- **Done (2026-12-01):** `bosun install-browser` (asks first, `--yes` skips) downloads the pinned Chrome for Testing
  158.0.8127.88 for linux64, mac-arm64, mac-x64 and win64 from Google's bucket, checks the size and SHA-256 pinned in
  the release while streaming, unpacks it (capped, no path escapes) into `<data>/browser` and swaps it in; `doctor`
  points to it. Tested against a local server (good archive, wrong hash keeps the old browser, wrong size, path
  escape) and run for real on Linux. Left: the settings page row, updates when a new version is pinned, and a hash
  check on the other three platforms' unpacked layout (only the Linux one was run).
- **Progress (2026-11-28, `release-plumbing`):** `BrowserLauncher::candidates` lists the search order (configured only,
  else bundled, downloaded into `<data>/browser`, system, per-user, snap/flatpak, `PATH`), `find_with_source` says
  which one won, and `doctor` prints it; tested. **Open questions for the owner:** (1) the Chrome for Testing JSON
  lists URLs but no SHA-256, so "verify its hash" needs either hashes pinned in our own signed feed (WP-69) or a
  download over HTTPS from `storage.googleapis.com` only with the size and a hash we publish; (2) unpacking the zip
  needs a new dependency (`zip`), which needs your approval; (3) the settings page row.
- **Done (2026-12-03, `wp-21-70`):** `GET /api/v1/browser` (tester) says which browser would be used (source, path),
  the version of a downloaded one (from `<data>/browser/VERSION`), the pinned version and whether the pin is newer;
  a browser the user chose (configured, system, bundled) is never called outdated. The Settings page has a Browser
  row; an admin can press Download or Update, which runs `POST /api/v1/browser/install` (admin, audited as
  `browser.install`, one at a time, in the background; the row polls until it ends and shows the error if it
  failed). After unpacking, `provision::check_layout` requires the executable at the platform's expected path
  (non-empty, and executable on Unix) before the old browser is replaced; synthetic archives for linux64,
  mac-arm64, mac-x64 and win64 are accepted and found by the launcher's search, an archive laid out for another
  platform is refused with the old browser kept. Tests: unit tests in `bosun-api` and `bosun`, the client test
  `the_browser_row_shows_the_source_and_an_available_update_and_installs_for_admins_only`, and a Playwright test
  (a seeded old download shows the update offer; the button is not pressed, since it would fetch 200 MB).
  **Not run:** the download and unpack on macOS and Windows (the layout check is against synthetic zips; the real
  archives' layout is as the Chrome for Testing documentation describes, with the Linux one confirmed), and the
  Download button end to end (the install path is tested against a local server, not through the UI).
- **Replaces:** M1 "Bundle Chrome for Testing with the desktop installers".

#### WP-22 Desktop packaging and updates · Phase 3 · L

- **Do:**
  - Windows: MSIX signed with Azure Trusted Signing (or another signing certificate), and a winget manifest.
  - macOS: a signed and notarised dmg (needs an Apple Developer account).
  - Linux: AppImage, deb and rpm (Flatpak later).
  - Signed auto-update, off by default when a managed-environment policy is set.
  - A tagged-release workflow with checksums and SBOMs.
- **Replaces:** Release items "Desktop installers" and "Auto-update for the desktop app".
- **Decision for the owner:** deferred (2026-11-23). Ship unsigned Windows builds for now. The free option to try later
    is SignPath Foundation, which signs open-source projects at no cost.
- **Progress (2026-12-03, `wp-19-22-desktop`), everything that needs no owner account:**
  - `release.yml` has a `desktop` job per target: it takes the engine from the `binaries` job as the sidecar
    (`crates/bosun-desktop/tauri.bundle.conf.json`, a merge config, so a plain `cargo build -p bosun-desktop` still
    works) and bundles Linux AppImage, deb and rpm (x86_64 and aarch64), macOS dmg (both architectures, ad-hoc signed,
    not notarised) and a Windows NSIS setup (x86_64, unsigned). The files are named `bosun-desktop-<ver>-<target>.<ext>`,
    so the publish job's checksums and cosign bundles cover them. On Linux the job installs the deb and runs the app
    headless (`BOSUN_DESKTOP_SMOKE`) before it uploads anything.
  - A winget manifest template (`packaging/winget`, filled by `scripts/winget-manifest.sh`) and the steps in
    `docs/releases.md`.
  - The design for signed auto-update, off by default under a managed-environment policy: `docs/desktop-updates.md`.
  - **None of the bundling has run yet** (`cargo tauri` is not installed on the dev machine; the job is first proven by a
    `workflow_dispatch` test run of `release.yml`). Windows on ARM is not built.
- **Needs the owner:**
  1. **Approve `tauri-cli`** (`cargo install tauri-cli`, a build tool run only in the release job, pinned in `release.yml`
     as `TAURI_CLI_VERSION`), or tell me to use something else. Nothing of it is in `Cargo.lock`.
  2. **Approve `tauri-plugin-updater`** (or the in-house `ring` alternative) before any update code is written; see the
     design. Also an update signing key as a release secret.
  3. The accounts: an Apple Developer ID and notarisation, a Windows signing route (SignPath Foundation or Azure Trusted
     Signing), and then MSIX if still wanted.
- **Left:** code signing and notarisation, MSIX, the updater itself, a Flatpak, the winget submission (needs a released
  Windows installer and a PR to `microsoft/winget-pkgs`), a macOS and Windows smoke run (only Linux has one).

#### WP-24 Docker and Podman support · Phase 3 · M

- **Why:** the container must work the same under Docker and Podman, rootful and rootless.
- **Do:**
  - **Image:**
    - Fully qualified base image names in the `Dockerfile` (`docker.io/library/node:…`, `docker.io/library/rust:…`).
      Podman refuses or asks about short names under strict short-name policy.
    - Keep the digest pins.
    - `HEALTHCHECK CMD ["/usr/local/bin/bosun", "healthcheck"]`. Podman keeps it only in Docker-format images, so
      build with `--format docker` or define the health check in compose and Quadlet as well.
    - Multi-arch (amd64, arm64).
    - Cosign signature and SBOM.
  - **Rootless:**
    - Document and test volume ownership for UID 65532 under user namespaces (`podman run
      --userns=keep-id:uid=65532,gid=65532`,
      or the `:U` volume option).
    - Use `:Z` on bind mounts under SELinux.
    - Check that the data directory permission checks work with mapped UIDs.
  - **Networking:**
    - Rootless Podman (`pasta`/`slirp4netns`) and Docker's userland proxy hide or rewrite client addresses, so
      `allow_clients` can't be the only control. Document it in `docker/bosun.toml`; recommend proxy auth when the
      port is published beyond loopback.
    - Show `host.containers.internal` versus `host.docker.internal` for reaching targets on the host.
  - **Deployment files:**
    - `compose.example.yaml` checked with both `docker compose` and `podman compose`. Keep to keys both support:
      `mem_limit`, `pids_limit`, `read_only`, `cap_drop`, `security_opt`, `tmpfs`.
    - A Quadlet unit (`deploy/podman/bosun.container` plus a `.volume`) for systemd-managed rootless Podman, with
      `ReadOnly=true`, `DropCapability=ALL`, `NoNewPrivileges=true`, `HealthCmd=`, `Secret=` for the data key, and
      `AutoUpdate=registry`.
    - Secrets: `docker secret`/compose secrets and `podman secret` both mounted at `/run/secrets/bosun_data_key`.
  - **CI:** an image job for Podman next to the Docker one (build with buildah/podman, run rootless, the same smoke
    test, Trivy).
  - **Docs:** a "Containers" page covering Docker, Docker rootless, Podman rootful and rootless, and a reverse proxy
    in front.
- **Done when:** CI builds and smoke-tests the image under Docker and rootless Podman, and the Quadlet unit starts,
  passes its health check and restarts on failure in a test VM or runner.

### WP-29 and WP-30: depth

#### WP-29 Encrypted projects · Phase 5 · L

- **Why:** project files hold captured credentials in the clear.
- **Do:**
  - Encryption inside the app: each project has its own key, wrapped by the data key. Bodies and header blocks are
    compressed, then sealed with XChaCha20-Poly1305, before they are stored.
  - Exporting a project asks for a passphrase (argon2id) to wrap the project key, so it can be shared.
  - No SQLCipher and no OpenSSL.
  - Searchable text stays unencrypted, or there is an option to skip indexing; this is a decision for the owner.
- **Done** (see `docs/releases.md`): owner decisions were passphrase-only key wrapping and no body search inside
  encrypted projects.
- **Replaces:** M8 "Encrypted projects (SQLCipher feature)".

#### WP-30 Multi-user server semantics · Phase 9 · L

- **Why:**
  - All users share one intercept queue and one history.
  - Proxy traffic isn't linked to any user.
  - Proxy auth is one shared plaintext credential, with no brute-force limit.
- **Do:**
  - Proxy credentials per user (a username plus an API token with a `proxy` scope).
  - Record which user sent each flow, and filter history by user.
  - Intercept queues per user, or claiming an item so others can't act on it.
  - Rate-limit failed proxy authentication.
- **Relates to:** M8 multi-user hardening.

#### WP-41 Repeater · Phase 3 · L

- **Do:**
  - Tabs, saved in the project (a migration, WP-35), with per-tab history and back/forward.
  - HTTP/1.1, HTTP/2 and WebSocket sends through WP-40.
  - A response diff with the previous send.
  - Send groups: in order, in parallel, and the single-packet attack for race conditions.
  - Endpoints in OpenAPI, a `bosun-client` method and `bosun repeater send` in the CLI (WP-26).
- **Done when:** API and Playwright tests cover tabs, history, diff and send groups; the CLI command sends a raw
  file.
- **Progress (2026-11-25):** the first slice is on `main`: connection reuse, HTTP/2 multiplexing, `/repeater/send` and
  `/repeater/settings`, the `bosun-client` methods and the Repeater page (history, diff, send groups, the out-of-scope
  toggle) and tabs saved in the project (`/repeater/tabs`, kept in the project's settings table rather than a new
  table; responses are not saved). WebSocket sends are in the API (`/repeater/ws`: raw handshake, frames with any opcode, flags and mask, a listen window; recorded as a flow with messages). The Repeater page has a WebSocket mode (a frame list per tab, the frames shown as they were sent and
  received), and `bosun repeater send` sends a raw request file (with `bosun login` and `bosun status` from WP-26 as
  its base). WP-41 is complete.

### WP-49 to WP-51: M4 passive scanning and reports

### WP-52 to WP-56, WP-68 and WP-72: M5 active scanning

#### WP-53 Browser crawler and the `BrowserEngine` trait · Phase 6 · L

- **Do:**
  - "Deckhand": chrome-headless-shell pooled over CDP (`bosun-browser`), one context per task, started on demand
    and stopped when idle, with the sandbox on.
  - The browser comes from WP-21's provisioning and is started with WP-01's clean environment.
  - A seccomp profile for the container, tested under Docker and Podman (WP-24).
  - A `BrowserEngine` trait so other engines can be added (WP-66).
- **Progress:** `bosun-browser` has the `BrowserEngine`/`Browser`/`BrowserPage` traits, a CDP driver over a pluggable
  `Transport` (loopback-only WebSocket included), a pool that starts the browser on demand and stops it when idle,
  and the crawler (DOM links and forms, scope, state and URL dedupe, depth/page/concurrency limits, `GET` form
  submission), all tested against a mock engine and a scripted CDP transport; fuzz target `cdp_messages`. Every
  request the browser makes is paused (`Fetch`) and put to the gate.
  - Done (2026-12-01): `ProcessEngine` starts any Chromium-family binary from a clean environment with its own profile
    directory and the sandbox on (`browser.no_sandbox` opts out), and `Pins` closes the DNS-rebinding gap: the gate's
    approved addresses become `--host-resolver-rules` (approved names mapped, everything else not found).
    `deploy/seccomp/bosun-browser.json` (checked by a test; run under rootful Docker with Chromium's sandbox as a
    non-root user). `POST /crawl/browser` (tester, audited, shares the spider's job list; `engine` field), `bosun crawl
    browser`, and a "Use a real browser" option in the Spider panel. A real-browser test finds a script-built link and
    skips when no browser is available (`BOSUN_BROWSER`, `PATH`, or a Playwright download).
  - Not done: the seccomp profile under rootless Docker, and the first CI run of the Podman step (`seccomp-browser`, which also runs the profile under Docker with Chromium's sandbox on and shows the stock profile failing); the run against the testbed (it has no script-built
    pages yet).
- **Done when:** the crawler finds script-generated links on the testbed; idle browsers are stopped.

#### WP-54 Active scan engine and the testbed · Phase 6 · L

- **Do:** the testbed (`bosun-testbed`), the engine (`bosun-active`), the `/scan/*` API, query/form/JSON/cookie/
  path/header insertion points, strength levels, pause and resume, and SQLi and reflected-XSS checks are done (see
  `docs/releases.md`; XML, multipart, nested-encoding and GraphQL-variable points landed too). Left:
  - Checks written in WP-50's language. (The persistent scan queue, `scan_*` events and the Scans panel with live progress are done: `docs/releases.md`.)
- **Done when:** a scan of the testbed finds its planted issues, pauses and resumes, and stays in scope.

#### WP-55 Core active checks · Phase 6 · S

- **Done:** every check in the original list, each with testbed coverage and a safe twin, destructive checks flagged
  and off by default, and prototype pollution decided as opt-in (see `docs/releases.md`).
- **Left:**
  - Out-of-band variants (blind XXE, SSRF-style JWT `jku`/`x5u`, blind command injection, blind SQLi) once WP-59 gives
    a callback channel.
  - JWT: RS256 to HS256 key confusion and an embedded `jwk` header (both need the server's public key or an RSA
    signer; no new dependency was added for them).
  - GraphQL: query depth and cost limits (needs a schema; today only introspection-free probes are used).
- **Done when:** the out-of-band variants are covered by testbed targets with a negative case each.

#### WP-56 `bosun-auth` and the authorisation matrix · Phase 6 · L

- **Do:**
  - Session handling: login macros, token refresh, recorded browser logins, re-auth on expiry. Credentials live
    in the encrypted vault (WP-68).
  - A multi-user authorisation matrix for IDOR and access-control testing across accounts.
- **Done when:** a scan of the testbed's logged-in area stays logged in, and the matrix finds its planted IDOR.
- **Built so far (engine, tested against the testbed):** `bosun-auth` has the matrix (`matrix::run`: replay a
  request as each account and as nobody, compare with the owner's answer, findings for broken access control and
  missing authentication) and `Session` (a login macro that keeps cookies or a token, signs in again when an answer
  looks expired, and stops after one failed sign-in). `bosun_active::scan_with_session` keeps a scan logged in.
- **Also done:** the `/auth-matrix` API and Access matrix panel, vault-backed login macros (`session`) on scan and
  crawl requests, matrix findings saved as issues, and the Scans panel with session fields (see `docs/releases.md`).
- **Left:** recording a login from the browser, and token refresh calls (a refresh request, as opposed to signing in
  again). Fuzz is not needed (nothing here parses untrusted input beyond HTTP responses already handled).

#### WP-72 Scanner benchmarks against ZAP · Phase 6 · M

- **Do:** run Bosun and ZAP against OWASP Juice Shop, DVWA, WebGoat, VAmPI/crAPI and the OWASP Benchmark;
  compare detection rate, false positives, scan time and peak memory. Publish the results and repeat each release.
- **Landed:** the harness in `bench/` (compose targets, `run.py`, scoring tests, manual `bench` workflow) and the method
  and empty results table in `docs/benchmarks.md`. **Left:** a real run, ground truth files, signed-in targets, crAPI.
- **Done when:** the numbers are published in the docs (WP-70).

### WP-58 to WP-60: M6 OAST and imports

#### WP-58 Lookout, the OAST server · Phase 7 · L

- **Do:**
  - A separate, self-hostable binary and image with DNS, HTTP/HTTPS (ACME) and SMTP listeners.
  - Per-payload correlation IDs, a polling API with per-client keys, automatic expiry of interactions, and no
    access to project data.
  - Reuses the server-mode features (WP-23) and the Docker and Podman pipeline, including a Quadlet unit (WP-24).
  - Its own threat model section.
- **Done when:** a test client registers, triggers DNS and HTTP interactions and polls them back.
- **Status (2026-11-30, branch `worktree-agent-aa116c8dd4e91be49`):** built and tested; the done-when is met by
  `crates/bosun-lookout/tests/end_to_end.rs`.
  - **Done:** crate `bosun-lookout` (library and binary `bosun-lookout`, `serve`, `keygen`, `healthcheck`); no
    dependency on other Bosun crates. DNS over UDP and TCP (authoritative for one zone, never recursive), HTTP,
    HTTPS from operator-provided PEM files, SMTP (receive only). Interactions are recorded under per-session
    120-bit tokens found in any label of the name, in memory, with expiry. Polling API (`POST /v1/sessions`,
    `GET /v1/sessions/{token}/interactions?after=`, `DELETE /v1/sessions/{token}`, `/healthz`) with per-client keys
    (only SHA-256 in the config), ownership checks, auth-failure lockout and rate limits. Size caps, per-source
    rate limits, connection caps and timeouts. Fuzz targets `lookout_dns` and `lookout_smtp` (in the CI matrix),
    property tests, `docker/lookout.Dockerfile`, `docker/lookout.toml.example`, `compose.lookout.example.yaml`,
    `deploy/podman/lookout.container`, a CI image job with a smoke test, `docs/containers.md`, and a Lookout section
    in `docs/threat-model.md`.
  - **Done (ACME, 2026-12-02, branch `wp-58-acme`):** an in-house RFC 8555 client in `crates/bosun-lookout/src/acme/`
    (no new crate in `Cargo.lock`; why in `docs/releases.md`). `[acme]` in the config orders the wildcard
    `*.<domain>` with DNS-01 answered by Lookout's own DNS server, serves it from the first moment it exists, and
    renews it (30 days before expiry by default) without a restart, with back-off after failures. State directory
    with the account key, certificate key and an audit log, all mode 0600. A mock CA (`bosun_testbed::start_acme`,
    strict about JWS, nonces and the CSR) and tests in `crates/bosun-testbed/tests/acme_lookout.rs`.
  - **Deferred (owner, 2026-12-02): the live runs below wait for a VPS; the code stays.**
  - **Left:** a run against a real CA (Let's Encrypt staging) on a real delegated zone; a certificate for the zone
    apex (HTTP-01 and TLS-ALPN-01 are not needed: the certificate is a wildcard); publishing
    the image from `release.yml`; running the container and the Quadlet unit on a real host with a delegated zone;
    NS, SOA and glue answers for the apex (only A, AAAA and empty answers today, so delegation depends on resolvers
    tolerating that; add before relying on it publicly); a `bosun-client` or interactsh-compatible surface is WP-59;
    a footprint budget entry for the Lookout image and idle memory.

#### WP-59 OAST client, payloads and checks · Phase 7 · M

- **Do:**
  - The client for Lookout and interactsh-compatible servers; its keys live in the vault (WP-68).
  - An OAST payload generator in Repeater (WP-41) and Intruder (WP-47).
  - OAST checks in the scanner (WP-54): blind SQL injection, SSRF, XXE, RCE, blind XSS, DNS rebinding probes.
- **Done when:** the testbed's blind SSRF is found through a local Lookout.
- **Progress (2026-12-01, branch `wp-59-oast-client`):**
  - **Done:** crate `bosun-oast` (register, poll with a cursor, delete; payload hosts `<tag>.<token>.<domain>`, with
    HTTP, HTTPS and email forms; lenient parsing and caps on what a poll returns; the API key never in `Debug`).
    Every call goes through `Gate::check` and connects to the pinned address, so the Lookout API must be in scope
    (a rule with `allow_private` for a local one). In `bosun-active`: `Options::oast` (`OastOptions`: the session and
    how long to wait), check `active-ssrf-oast` (a probe host in every insertion point; at low strength only
    URL-like names), and a collect step after the units that polls and reports the probes that were called back,
    keyed by tag (HTTP is `certain`, a name lookup alone is `firm`). `Report::oast_error`. Testbed `GET /fetch?url=`
    (blind SSRF, fetches in the background) and `/fetch-safe`, with `start_with_fetch`. The done-when is met by
    `crates/bosun-active/tests/oast.rs` (real Lookout, planted case, safe twin, no callback, out-of-scope server).
  - **Done (wiring):** `POST /scan/scans` takes `oast {api_url, vault_key, wait_secs}`; the engine opens the key
    from the vault (kind `oast_key`) when the scan starts, connects through the gate, and a failed connect fails that
    scan with the reason. Naming the check without a server is a 400. `ScanDetail.oast_error`; audit entry names the
    server and entry id. `bosun scan --oast-url --oast-key <vault id> --oast-wait`. Scans panel fields.
    Tests: `crates/bosun-api/tests/scan_oast.rs`. `docs/openapi.json` and the web types are regenerated.
  - **Done (checks):** `active-cmdi-oast`, `active-sqli-oast`, `active-xxe-oast` (HTTP callback is `certain`) and
    `active-xss-blind` (destructive, so only when named; `firm`), each with a planted testbed target and a `-safe`
    twin (`/blind-cmd`, `/blind-sql`, `/blind-xml`, `/blind-note`); tests in `crates/bosun-active/tests/oast.rs`.
  - **Done (JWT):** `active-jwt-jku-oast` (each token resent with `jku` and `x5u` pointing at the OAST host, original signature kept; HTTP callback is `certain`), testbed `/api/jwt-jku` and `-safe`.
  - **Done (shared session, Repeater and Intruder; branch `wp-59-oast-payloads`):** one OAST session per project
    (`PUT/GET/DELETE /oast`, started on first use, shared by Repeater, Intruder and scans through a `Hub` that polls
    once and gives each user its own cursor). Repeater: `{{oast}}`, `{{oast:http}}`, `{{oast:https}}`,
    `{{oast:email}}` in a request are each replaced at send time by a host with a tag of its own
    (`SendResult.oast_tags`). Intruder: an `oast` payload source (`count`, `form`), resolved before the attack starts, so
    each request has a fresh tag; a preview does not start the session. `POST /oast/payload` gives one by hand. A
    callback is matched to its flow by tag (tables `oast_probes`, `oast_callbacks`, migration 15), the flow gets the
    tag `oast-callback`, the callback is listed (`GET /oast/callbacks`, `POST /oast/poll`, event `oast_callback`) in
    the Scans panel and on the flow, and one issue per callback is raised (`oast-callback`, `certain` for HTTP).
    Scans use the same session (`oast` in `POST /scan/scans` now only sets or adopts it). Client methods, audit
    entries `oast.set`, `oast.clear`, `oast.payload`. Tests: `crates/bosun-api/tests/oast_shared.rs` (testbed `/fetch`
    and `/fetch-safe` through Repeater and Intruder, shared zone, no server set is a 400), plus unit tests in
    `bosun-oast`, `bosun-store`, `bosun-intruder`. Threat model updated.
  - **Done (interactsh):** `bosun_oast::interactsh` speaks the protocol (register, poll, deregister, through the gate,
    host layout, lenient parsing with caps) behind a `Crypto` trait, with a built-in RSA-OAEP-SHA256 and AES-256-CFB
    implementation (`rsa` 0.9, `aes` 0.8, `rand_core` 0.6; owner approved; CTR as current servers send it, CFB as a
    fallback). Run against a real interactsh server v1.4.1 (`tests/interactsh_live.rs`, enabled by
    `BOSUN_INTERACTSH_URL`), which found three bugs the stand-in hid: `"data": null` answers, the tag alphabet it
    recognises, and CTR instead of CFB. Fuzz target `oast_interactsh`.
  - **Done (leftovers):** `bosun oast status|set|clear|payload|poll|callbacks` (`--json`; through `bosun-client`);
    `active-dns-rebinding-oast` (the page fetched under its own `Host` and under two fresh OAST names, same address;
    reported `low`/`firm` only when all three are the same 2xx page of at least 64 bytes; the first name is also a
    probe, so a server that connects to its Host header is reported `certain`), testbed `/internal/console` and
    `-safe` (421 for an unknown Host). Design and limits in `docs/threat-model.md`.
  - **Done (2026-12-01):** the `interactsh-live` CI job builds interactsh-server v1.4.1 and runs the live test against it.

#### WP-60 Imports: what is left

- **Do:** everything is done, including live introspection and HAR/Burp responses. Nothing left except format
  additions as people ask for them.

### WP-61 to WP-63: M7 plugins and advanced checks

#### WP-61 Plugin host · Phase 8 · L

- **Status (2026-12-03): done.** `crates/bosun-plugin` is built and tested, the engine loads packages from `<data>/plugins`, and Settings, Plugins has the trusted keys and the approval flow. Decisions: the engine is `wasmi` (an interpreter),
  not `wasmtime` (the owner agreed: much lighter, and plugins run short hooks), so the interface is a versioned
  core-module ABI (JSON in and out, documented in the crate docs) rather than a component-model WIT; the ABI does not
  depend on the engine. Nothing calls a plugin yet: the hooks are WP-62.
- **Built:** `bosun-plugin` (wasmi host, ABI v1, fuel/memory/output/request caps, no WASI, requests through
  `Gate::check`, Ed25519-signed packages, fuzz target); in the engine `crates/bosun-api/src/plugins.rs` (packages in
  `<data>/plugins`, trusted keys and approvals bound to the package SHA-256, four audited `/plugins` endpoints,
  client methods, Settings, Plugins panel). Check feeds are signed separately (advisory feeds, WP-69).
- **Left (moved to "Starting point", item 2):** the real fuzz run, an e2e test of the panel, a CLI command, a
  per-call cost measurement, a per-plugin memory budget.
- **Done when:** tests show a plugin can't exceed its caps, reach the network outside the gate, or load unsigned
  when signatures are required.

#### WP-62 Plugin SDK and hooks · Phase 8 · L

- **Do:**
  - A Rust guest SDK, example plugins and docs; later, SDKs for other languages that compile to WASM.
  - Hooks: passive and active checks, message editors and views, payload generators and processors, context
    menu actions, and UI panels in a sandboxed iframe (the CSP rules hold).
- **Done when:** each hook has an example plugin with a test.

#### WP-63 Advanced checks · Phase 8 · L

- **Do:** request smuggling (CL.TE, TE.CL, H2 downgrade, client-side desync, using WP-40's raw HTTP/2 frames), web
  cache poisoning and deception, DOM XSS through browser instrumentation (WP-53), race conditions (WP-41's
  single-packet sends), and OAuth/OIDC misconfiguration.
- **Done when:** each check has a testbed case.
- **Status (2026-12-02, on `batch-6`): all seven kinds done.** All are in `bosun-active` (`cache.rs`, `smuggle.rs`,
  `oauth.rs`, `race.rs`), each with a vulnerable page and a safe twin in `bosun-testbed`. Details are in
  `docs/releases.md`, "Advanced checks".
  - Done: web cache poisoning and deception; request smuggling by timing (CL.TE, TE.CL at high strength, and over h2 H2.TE
    and H2.CL at high strength; opt in); OAuth `redirect_uri` and the OIDC provider document; race conditions (opt in,
    destructive, in one HTTP/2 write on h2 targets); the TLS + h2 testbed (`start_secure`, `start_secure_with`).
  - DOM XSS through browser instrumentation (`bosun-browser/src/domxss.rs`, `active-dom-xss`, opt in; see
    `docs/releases.md`).
  - Client-side desync (`bosun-browser/src/desync.rs`, `active-client-side-desync`, opt in): a blank page in the
    browser sends a `no-cors` `POST` whose body is a cut-off request, then asks again; the answer to the smuggled
    request on the same connection is the finding. Testbed `start_desync`, real-Chromium test (it ran and passed here).
- **DOM XSS leftovers (not blocking):** an e2e (Playwright) case through the UI; `location = ...` assignments as a
  sink (the property cannot be wrapped: needs a different approach, e.g. watching navigations); findings have no flow
  (`flow_id` 0) and the browser's loads do not count against `max_requests`; no full-scan-through-the-API test against
  a real browser (the API stack has none).
- **Client-side desync leftovers (not blocking):** one probe per origin, from the first URL of the origin; the
  smuggled request is a `GET` only (no `POST` pause, no cookie or `Host` variants); HTTP/1.1 only (a browser on
  HTTP/2 to the target cannot show it); the `POST` body is not varied (`Content-Type`, chunked); no e2e (Playwright) case.
- **Smaller leftovers in WP-63 (not blocking):** the smuggling checks are timing only (no confirming request that is
  read as two); no `Transfer-Encoding` obfuscations (`xchunked`, tab or space before the colon, duplicated headers) for
  CL.TE and TE.CL; cache poisoning tries three headers only; cache deception tries `.css` only (not `;.css`, `%2f`,
  `%0a` or dot-segment variants); no OAuth `state`, PKCE or `response_type` checks on the authorization request; the
  race check needs a state-changing request given as a target, and has no baseline for counters that increase.

### WP-64 to WP-74: M8, release and the long tail

#### WP-64 Teams: OIDC, per-project permissions, collaboration · Phase 9 · L

- **Do:** OIDC sign-in, per-project permissions, and collaboration (shared projects with live updates over the
  WP-17 event stream). Builds on WP-30's per-user attribution.
- **Done when:** two users on one server see each other's work live and can't open projects they aren't allowed
  to.

#### WP-65 In-container browser over CDP screencast · Phase 9 · L

- **Do:** a browser inside the container (WP-53's engine), streamed into the web UI over a CDP screencast, so
  server users can browse through the proxy without configuring their own browser. Input events go through the
  API with role checks; the stream is shown in the UI without executing target content in the UI's origin.
- **Done when:** a Playwright test browses the testbed through the streamed browser.

#### WP-66 Alternative browser engines · Phase 9 · M

- **Do:** Lightpanda as an opt-in fast crawler engine behind the `BrowserEngine` trait, falling back to Chromium
  when a page breaks. Keep a note here on Servo's progress as an embeddable pure-Rust engine.
- **Done when:** the crawler runs on Lightpanda with the fallback tested.

#### WP-67 `bosun-tui` · Phase 9 · L

- **Do:** a ratatui client over the API using `bosun-client` (WP-14): history, intercept, Repeater, scan
  progress.
- **Done when:** the TUI can intercept and forward a request against a test engine.

#### WP-69 Release workflow · Phase 3 · M

- **Do:**
  - Tagged builds for Linux, macOS and Windows (x86_64 and aarch64), and multi-arch images for Docker and Podman
    (WP-24).
  - A CycloneDX SBOM, cosign-signed images and artifacts, checksums and release notes.
  - The weekly scheduled CI run publishes a fresh SBOM.
  - The signing set up here is reused for plugins and check feeds (WP-61).
- **Done when:** a test tag produces a complete, verifiable release.

#### WP-70 Docs site · Phase 3 · M (grows every phase)

- **Do:** getting started, CA and browser setup, containers (Docker, Docker rootless, Podman, Quadlet, reverse
  proxy), the desktop apps, the CLI, and the API reference from the OpenAPI spec (WP-13). Later phases add
  writing checks (WP-50) and plugins (WP-62).
- **Done when:** the site builds in CI and is published with each release.
- **Progress (2026-11-30):** `scripts/build-docs.py` (Python standard library only, so no new dependency in the
  Rust workspace or npm; mdBook is not installed here) builds `docs/` into static HTML: new pages in `docs/site/`
  (home, install and quick start for a binary, Docker and Podman, the proxy and the CA, the desktop apps and the
  CLI) plus the existing `containers`, `ui-tls`, `releases-verify`, `ci` (scanning), `query-language`,
  `login-flows`, `api`, `architecture` and `threat-model` pages, and an API reference generated from
  `docs/openapi.json`. The build fails on a missing page or a broken link. The `docs` job in `ci.yml` builds it on a
  GitHub-hosted runner and uploads it as an artifact. Still open: publishing with each release (host, for example
  GitHub Pages, needs a decision), search, and a re-read of the new pages against a clean install.
- **Progress (2026-12-03, `wp-21-70`):** `docs/site/writing-checks.md` (the YAML check language as it is: passive
  checks only can be stored and run; the `requests:` section parses but nothing runs it, and the page says so; the
  Nuclei importer is library-only), with a test that loads every example and checks it against a sample response and
  checks the error messages it quotes; `docs/site/reverse-proxy.md` (Host, Origin, cookies and forwarded headers,
  Caddy, nginx, containers, symptoms; the Host and Origin behaviour was checked against a running `bosun serve`
  with curl, the Caddy and nginx snippets were not run); `docs/site/plugins.md` as a "planned, not available"
  design stub taken from WP-61 and WP-62 only. Search was not done (it would need a client-side index and script;
  the pages are few and the browser's find works). No dependency was added. The converter is deliberately
  small; switch to mdBook if the pages outgrow it.

#### WP-71 Migration guide from Burp and ZAP · Phase 9 · S

- **Do:** shortcut equivalents, and how to import projects and history (WP-60). No Burp, Collaborator or ZAP
  branding.

#### WP-73 Accessibility and keyboard shortcuts · Phase 5 · M

- **Do:** keyboard navigation and visible focus everywhere, ARIA roles for tables, tabs and dialogs, contrast that
  passes WCAG 2.2 AA in light and dark themes, and a shortcut map (familiar to Burp users where sensible), with a
  shortcut help overlay. Shortcuts must not clash with WebView2 or the Tauri webview.
- **Done when:** axe checks in the Playwright suite (WP-36) pass on every main view.
- **Progress (2026-11-25, PR #25):** shortcut map and help overlay, visible focus, ARIA roles, a CI contrast check of
  every text token in both themes, an in-page accessibility audit and a keyboard-only test in the e2e suite. Still
  open: the axe-core scan and a screen-reader pass.
- **Progress (2026-12-02):** the axe-core scan is in (`@axe-core/playwright` 4.14.1, pinned in `e2e/package.json`, owner
  approved): WCAG 2.0 to 2.2 A and AA plus axe's best practices, in both themes, on the main view, context menu, Layout
  menu, palette, shortcut help, layouts dialog and every panel the header offers; zero violations, no exceptions.
  Only the screen-reader pass is open (needs a person).

#### WP-74 HTTP/3 · Phase 9 · L

- **Do:** HTTP/3 (QUIC) for the client side (the browser to the proxy) and upstream, on a rustls-based QUIC stack,
  with recording and interception like HTTP/2.
- **Done when:** a browser using HTTP/3 through the proxy is recorded, and an upstream HTTP/3-only test server is
  reachable.


### WP-75 to WP-90: gaps found against other tools

From `docs/competitive-analysis.md` (2026-11-25), which compares Bosun with Burp, Caido, mitmproxy, Proxyman, ZAP and
others. Every package here follows the platform contracts above. Packages that decode or parse untrusted input get a
fuzz target; ones that send traffic go through the gate.


#### WP-78 Proxy modes: reverse proxy, WireGuard or local capture, TLS key log · Phase 9 · L

- **Do:**
  - Reverse-proxy mode: listen in front of one upstream and rewrite Host.
  - A TLS key log file option (`SSLKEYLOGFILE` format) so Wireshark can decrypt captures; off by default, with a
    warning because the file exposes traffic secrets.
  - WireGuard or local capture mode and guided setup for phones and emulators, on top of the transparent proxying already in (WP-31).
  - Decided (2026-12-02): per-OS local capture first; WireGuard is not planned.
  - Done (2026-12-03): generated per-OS capture plans (nftables, pf, Windows proxy settings; see `docs/releases.md`).
  - The first pull request may be reverse mode and the key log alone; they can be pulled into an earlier phase.
- **Done when:** a test client through each mode is recorded and the scope gate still applies; the key log decrypts a
  captured session in a test; the threat model covers the new listener and the key file.

#### WP-80 Command palette and one shared message viewer · Phase 5 · M

- **Do:**
  - A keyboard command palette (go to a page, open a flow, run a saved filter, toggle settings), with keyboard
    paths for every item (builds on WP-73).
  - Check that History, Repeater, Intruder results and Findings all use the same message viewer and editor (WP-44),
    and that tabs can be reordered or grouped.
- **Done when:** a Playwright test drives the palette and the viewer is shared by each tool.
- **Progress (2026-11-25, PR #25):** the palette (fuzzy search, recent commands, keyboard paths), the command registry,
  tabs that can be reordered, grouped and moved by drag and drop, and the shared viewer are built, with Playwright
  tests. Still open: Repeater, Intruder results and Findings using the shared viewer when those panels land.


#### WP-83 SQL injection exploitation helper (opt-in) · Phase 8 · L

- **Decided (owner): exploitation stops at proof.** The helper confirms an injection and fingerprints the database
  harmlessly: DBMS type and version, the current database name and the current user. It does not dump tables, rows,
  credentials or files, and it never sends stacked or destructive statements. This is a limit of the design, not a
  setting: payloads come from a fixed list and each is checked against a deny list before it is sent
  (`bosun-active/src/fingerprint.rs`, `safe`).
- **Done:** check `active-sqli-fingerprint` (CWE-89, high; certain for error-based, firm for the others):
  error-based (MySQL, PostgreSQL, SQL Server: all three values come back in the error), boolean blind (MySQL,
  PostgreSQL, SQL Server, SQLite: an always-true and an always-false condition, twice, then a DBMS probe, then each
  value one character at a time by comparison, at most 24 characters of the version and 32 of a name) and time based
  (MySQL, PostgreSQL: names the DBMS only; SQL Server's delay needs a stacked statement, so it is not used).
  Intrusive and opt-in: off unless named (`bosun_active::OPT_IN`, `INTRUSIVE`), it needs each target confirmed
  (`Options::fingerprint_confirmed`, the API's `confirm_fingerprint`, `host:port`), an unconfirmed target gets no
  request and is listed in `Report::unconfirmed`, naming the check with no confirmed target is a 400, and it cannot be
  scheduled. The start of such a scan is audited with the confirmed targets. Every request goes through
  `Gate::check` (`Shared::send`) with the scan's delay and request cap, and the check adds a 15 ms pause before each
  probe. `/scan/checks` reports `opt_in` and `intrusive`; the Scans panel warns and asks for the confirmation.
  Testbed: `/sqli/error/{mysql,pg,mssql}`, `/sqli/blind/{mysql,pg,mssql,sqlite}`, `/sqli/time/{mysql,pg}`, each with
  a `-safe` twin (`crates/bosun-testbed/src/sqlsim.rs`; no tables). Tests: `bosun-active/tests/sqli_fingerprint.rs`,
  the unit tests in `fingerprint.rs`, `bosun-api/tests/scan.rs`.
- **Done (follow-up):** Oracle (boolean blind; the version is one read of `V$VERSION`, the single extra `FROM` that
  `safe` allows) and tamper transforms: mixed-case keywords, tabs for spaces and a doubled `AND`, tried in that order
  only when an always-true condition gets a different page from the unchanged value. They change spelling only; `safe`
  checks the plain meaning. Testbed `-waf-case`, `-waf-space`, `-waf-strip`.
- **Done (follow-up, 2026-12-03):** the DBMS hint and a trial against real applications.
  - Hint: `Options::dbms_hints` (`host:port` to a DBMS name) puts that DBMS first in the error, boolean and time
    probes; none is skipped, so a wrong or unknown hint changes only the request count, never a result. The scan API
    derives it (`scan.rs`, `dbms_hints`) from the WP-82 technology fingerprint of up to 20 recorded flows of each
    confirmed target (nothing is sent; `bosun-active` still does not depend on `bosun-checks`): IIS/ASP.NET to SQL
    Server, PHP/WordPress/Laravel/CodeIgniter/Drupal/Joomla to MySQL, Django/Rails to PostgreSQL, anything else no
    hint. Testbed saving: SQL Server error-based 5 to 3 requests, PostgreSQL 4 to 3, Oracle blind 322 to 318. A MySQL
    hint saves nothing (MySQL is already first).
  - Trial (2026-12-03, `bosun-active/tests/trial_real_apps.rs`, ignored by default): the check against DVWA
    (`ghcr.io/digininja/dvwa:latest` with MariaDB 11, security low, signed in) and OWASP Juice Shop (the `bench/compose.yaml` containers,
    bound to 127.0.0.1, removed afterwards), 17 targets (8 DVWA pages, 9 Juice Shop endpoints), medium strength,
    concurrency 4. First run: **4 false positives** on Juice Shop, all one cause: its "Unexpected path" error page
    quotes the URL, percent-encoded or with the punctuation dropped, and `read_error` took the echoed payload for a
    PostgreSQL version (it only recognised an unencoded echo). Fixed (the candidate is percent-decoded and compared
    with the expression's letters and digits; regression tests `error_text_is_read_after_the_marker_not_from_an_echo`
    and the testbed `/sqli/echo/{db}` route). After the fix: **0 false positives** on the 17 targets, DVWA's three
    injectable pages found (`sqli` and `brute` error-based, `sqli_blind` boolean-blind; MariaDB version, database and
    user read), **0 of 2** Juice Shop injection points found (product search and login need a closing parenthesis and
    a comment to neutralise the rest of the statement; comments are on the deny list, so this is a limit of the
    design, not a bug). Requests: the default checks alone 1,515 for those targets; the fingerprint check alone 2,103
    (about 1.4 times, and it is opt-in); a MySQL hint changed nothing there. Single run, one machine, not a benchmark.
- **Left:** a stacked-free SQL Server time technique, and a UI e2e test.
- **Done when:** tests against the testbed's vulnerable endpoints; an unconfirmed target is refused. Both covered.

#### WP-84 Scheduled scans and scan diff · Phase 8 · M

- **Do:** recurring scans from a project or saved scan config (server mode), a comparison of two runs (new, fixed and
  unchanged findings), and notifications only to destinations the user configured.
- **Done when:** a scheduled run produces a diff in a test; the schedule survives a restart.
- **Status:** done. Schedules run every N seconds or at UTC cron times; `PUT /notifications` (admin) sets webhook
  destinations that are told, through a gate restricted to exactly those hosts, when a scheduled scan ends.

#### WP-85 Issue tracker export · Phase 7 · S

- **Do:** the export of a finding as a GitHub, Jira or Linear issue body is done (`GET /issues/{id}/tracker`,
  redacted by default, audited). Pushing is done too: `PUT /trackers` (admin, audited) sets the allowed hosts and,
  per tracker, the destination and the vault entry holding the credential (WP-68); `POST /issues/{id}/push` (tester,
  audited, secrets redacted by default) creates the issue through the raw engine with a gate restricted to the
  allowed hosts (`Gate::restricted_to`), so the kill switch, rate limit and private-address refusal still apply.
  Only a key and a link are read from the tracker's answer (fuzz target `tracker_answer`). The created link is kept
  per issue and tracker (table `issue_links`, project schema 14): a second push sends nothing and returns it
  (`already: true`); `GET /issues/{id}/links` (viewer) lists them. The Settings page has the tracker form
  (admin; the credential is picked from the vault) and an issue has a push button per configured tracker;
  `bosun issue push ID --tracker T` does the same from the CLI. A tracker's `auth` is `token` (its own scheme) or
  `bearer` (Jira Server/Data Center personal access tokens, OAuth access tokens); an optional `oauth` block (token
  endpoint on the allowed list, client id, vault entries for the refresh token and client secret) refreshes the
  access token once on a 401, writes the new secrets back to the vault and audits `trackers.oauth_refresh`. The
  link check, send and stored link run under one lock, so two simultaneous pushes reach the tracker once.
- **Done when:** tests against a mock tracker; a host off the allow list is refused. Both are covered
  (`crates/bosun-api/tests/trackers.rs`).

#### WP-86 Optional AI assistance · Phase 9 · L

- **Do:**
  - Off by default. Explain a response, suggest test ideas, draft a check from a finding. The user supplies a local
    or remote model endpoint; nothing is sent anywhere until they configure one, and what is sent is shown first.
  - Model output is untrusted input: it is never executed or rendered as HTML, and any request it proposes goes
    through the gate and needs the user's approval. No agent mode without a separate decision.
  - Scope and cost: decided to write the proposal first (`docs/proposals/ai-assistance.md`); no code until the owner accepts it.
- **Done when:** the threat model covers it; tests show that nothing leaves without configuration and that proposed
  requests are gated.

#### WP-88 Portable mode · Phase 7 · S

- **Status:** done (2026-12-03), see `docs/releases.md`. The brief is kept below.

- **Why (owner, 2026-12-03):** Bosun should be usable as a bare binary: download it, run it, nothing installed and no
  administrator rights. Today `bosun.exe` is one file and `serve --data-dir <folder>` keeps all state in that folder,
  but without the flag state goes to the user's profile (`%APPDATA%\Bosun` on Windows).
- **Do:** a `--portable` flag, and a marker file next to the executable that has the same effect: the data directory
  (config, projects, the CA, the downloaded browser, logs) is a folder beside the binary, never the user profile.
  `bosun doctor` and the start-up line say which mode is active and where state lives. An explicit `--data-dir` wins.
  A read-only location for the binary gives a clear error that names the flag.
- **Done when:** tests start the engine from a temporary folder with the marker present and find no file written
  outside it (including the CA and the browser download); the explicit flag still wins; the docs say what is and is
  not left behind.

#### WP-89 `bosun run -- <cmd>` · Phase 7 · M

- **Status:** done (2026-12-03), see `docs/releases.md`. The platform check in `platforms.yml` has not run yet on macOS and Windows. The brief is kept below.

- **Why (owner, 2026-12-03):** for testing an app or API, route its traffic through Bosun for visibility "dynamically
  and without major system configurations and changes". The only no-change route today is Open browser (its own
  profile). Command-line tools, language runtimes and desktop apps have no equivalent, and `capture print` changes
  the system.
- **Do:** start a child process with the proxy and the CA made visible to it for that process only:
  `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (and lower-case forms), plus the CA bundle variables the common
  runtimes read (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`,
  `AWS_CA_BUNDLE`, and the Java trust-store options). Start or attach to the engine's proxy listener, print what was set,
  and exit with the child's exit code. Nothing is installed into the system trust store and no system proxy is
  changed; system-wide CA trust stays a separate, opt-in step. Say plainly what it cannot do: programs that ignore
  these variables (some native apps, anything with pinned certificates) need `--reverse-upstream` or
  `capture print`.
- **Done when:** tests run a child that prints its environment and a child that makes an HTTPS request through the
  proxy and trusts only the per-run CA; the exit code passes through; the system settings are unchanged
  afterwards (checked on the platform CI job, `platforms.yml`); the outbound-request rules still apply.

#### WP-90 Docs: lead with the no-system-change ways in · Phase 7 · S

- **Status:** done (2026-12-03), except the README line on Open browser, which stays until the owner's Windows test and the platform checks cover it.

- **Do:** reorder the install and proxy pages so a new user meets, in this order: the bare binary (WP-88), Open
  browser, `bosun run -- <cmd>` (WP-89), a reverse listener for apps that ignore proxy settings, and only then the
  per-OS `capture print` plans, labelled as the last resort for apps that ignore proxy variables and flags. Trusting
  the CA system-wide is described as opt-in, with what it exposes. The README line saying Open browser is unverified
  on Windows and macOS is replaced by the result of the platform checks once they are done.
- **Done when:** the docs-site build passes; each way in names what it changes on the machine (nothing, one browser
  profile, one process, the system).

---

## Milestone checklists

The features each milestone delivers. Every open item names the work package (or phase gate) that delivers it;
the phase plan above sets the order. Tick an item here when its package lands.

### M1 Proxy: done except these items

- [ ] Bundle Chrome for Testing with the desktop installers (download, verify by SHA-256, keep it updated): **WP-21**
- [ ] Response interception rules (intercept only when the response matches a condition) → **WP-38**
- [ ] Proxy listener management in the UI (several listeners, per-listener options) and a live-config reload → **WP-38**
- [ ] Request/response size and timing stats in history → **WP-38**
- [ ] HTTP/3 (QUIC) for the client side and upstream → **WP-74**
- [ ] Health endpoint and a `bosun healthcheck` subcommand for container health checks (distroless has no curl):
  **WP-23**

### M2 Manual tools

- [x] Optional `legacy-tls` backend (OpenSSL, opt-in feature) for very old targets, upstream only → **WP-46**
- [ ] **Repeater**: tabs, per-tab history (back/forward), h1/h2/WebSocket, raw bytes, "update Content-Length",
  follow redirects (optional), response diff with the previous send, send groups (in order or in parallel,
  single-packet attack for race conditions) → **WP-41**
- [ ] **Logger** as its own panel (History already lists every source) → **WP-43**
- [ ] Request editor with syntax highlighting (CodeMirror 6), a hex editor, and pretty-printing of JSON, XML and
  HTML (as text, never rendered) → **WP-44**
- [ ] The scope gate enforced for every tool request (refuse out-of-scope, a per-host rate limit, the stop switch),
  with pinned addresses: **WP-10** must land first
- [ ] Map Local, Map Remote and throttling → **WP-76**
- [x] gRPC, Protobuf and GraphQL-aware views and rules → **WP-79**
- [ ] A command palette, and one message viewer shared by every tool → **WP-80**

### M3 Intruder and Sequencer

- [x] **Intruder** attack types: sniper, battering ram, pitchfork, cluster bomb → **WP-47**
- [x] Payload sources: simple lists, files, numbers, dates, brute-forcer, character substitution, case
  modification, null payloads, recursive grep, results of earlier attacks → **WP-47**
- [x] Payload processing: prefix and suffix, encode and decode, hash, regex replace, skip rules → **WP-47**
- [x] Bundled wordlists and support for SecLists → **WP-47**
- [x] Results table: grep match, grep extract, status, length and timing columns, sorting, filtering, export → **WP-47**
- [x] Resource pools: concurrency, delays, throttling, retries → **WP-47**
- [ ] **Sequencer**: live capture (from a request and a token location) and manual load → **WP-48**
- [ ] Analysis: FIPS 140-2 tests (monobit, poker, runs, long runs), character-level and bit-level analysis,
  entropy estimate, a verdict, exportable results → **WP-48**

### M4 Passive scanner, the check engine and reports

- [ ] Passive scanner on all proxied traffic (and on imports), off the hot path, deduplicated → **WP-49**
- [ ] Finding model: issue type, severity, confidence, evidence (highlighted request and response ranges),
  remediation, CWE and OWASP references, status (new, confirmed, false positive) → **WP-49**
- [ ] `bosun-checks`: a YAML check language (request templates, matchers, extractors, OAST hooks), versioned and
  validated → **WP-50**
- [ ] Import a compatible subset of Nuclei templates (MIT; keep their notices) → **WP-50**
- [x] Port ZAP's passive rules where useful (Apache-2.0; attribution in `NOTICE`) → **WP-50**
- [ ] Passive checks for: security headers, cookie flags, CSP weaknesses, CORS, information disclosure (stack
  traces, versions, private IPs, keys), mixed content, vulnerable JS libraries (Retire.js-style data), JWT
  issues, cacheable sensitive responses, open redirect hints, and directory listings → **WP-50**
- [ ] `bosun-report`: HTML (self-contained, no script), JSON, SARIF, JUnit and Markdown; secrets redacted by default
  → **WP-51**
- [ ] An issues view in the UI with filters and grouping, and links back to the evidence → **WP-49**
- [x] Technology fingerprints and known-vulnerable component findings from an offline advisory feed → **WP-82**

### M5 Active scanning

- [ ] `bosun-crawl`: an HTTP spider (forms, links, robots.txt, sitemap.xml) bounded by scope and depth → **WP-52**
- [ ] Browser crawler: chrome-headless-shell pooled over CDP (`bosun-browser`), one context per task, started on
  demand and stopped when idle, sandbox on, a seccomp profile in the container. Working name: "Deckhand". → **WP-53**
- [ ] A `BrowserEngine` trait so other engines can be added (see M8) → **WP-53**
- [x] Insertion points: query, body (form, JSON, XML, multipart), headers, cookies, path segments, nested
  encodings (Base64 or JSON inside a parameter), GraphQL variables (WP-54, see `docs/releases.md`)
- [ ] Scan policies (checks, strength, thresholds), scan queue, pause/resume, a live progress view → **WP-54**
- [~] Core active checks: SQL injection (error, boolean, time), reflected and stored XSS, SSTI, OS command
  injection, path traversal and LFI, XXE, open redirect, CRLF and header injection, Host header attacks, CORS
  misconfiguration, file upload, JWT attacks, deserialization indicators, prototype pollution, GraphQL issues,
  auth and session weaknesses, TLS configuration → **WP-55** (in band done; out-of-band variants wait for WP-59)
- [x] "Destructive" checks flagged and off by default → **WP-55** (done, see `docs/releases.md`)
- [ ] `bosun-auth`: session handling (login macros, token refresh, recorded browser logins, re-auth on expiry) →
  **WP-56**
- [ ] Multi-user authorisation matrix (IDOR and access-control testing across accounts) → **WP-56**
- [x] `bosun scan` CLI: headless CI scan from a URL or an API definition, exit code from a severity
  threshold, SARIF output → **WP-57**
- [ ] An in-repo `testbed` crate with known vulnerabilities, so scanner tests in CI are deterministic → **WP-54**
- [x] Content and parameter discovery (forced browsing) → **WP-81**
- [x] Scheduled scans and a diff between two runs → **WP-84**

### M6 OAST server and API imports

- [~] **Lookout** (built, ACME done; image publishing and a real-host run left, see WP-58): a separate, self-hostable OAST server binary and image with DNS, HTTP/HTTPS (ACME) and SMTP
  listeners, per-payload correlation IDs, a polling API with per-client keys, automatic expiry of interactions,
  and no access to project data → **WP-58**
- [ ] Client side: Lookout or interactsh-compatible servers, and an OAST payload generator in Repeater and Intruder →
  **WP-59**
- [ ] OAST checks: blind SQL injection, SSRF, XXE, RCE, blind XSS, DNS rebinding probes → **WP-59**
- [ ] Imports: OpenAPI/Swagger 2 and 3, GraphQL introspection, Postman collections, HAR, plain URL lists; and
  Burp XML exports where the format allows → **WP-60**
- [ ] Push findings to GitHub, Jira or Linear → **WP-85**

### M7 Plugins and advanced checks

- [ ] `bosun-plugin`: a wasmtime component-model host, a WIT interface, fuel and memory caps, no WASI filesystem or
  network, all I/O through host calls that go through the scope gate → **WP-61**
- [ ] Capability manifests that the user approves; minisign-signed plugins and check/template feeds → **WP-61**
- [ ] A Rust guest SDK, example plugins, docs; later SDKs for other languages that compile to WASM → **WP-62**
- [ ] Plugin hooks: passive and active checks, message editors and views, payload generators and processors,
  context menu actions, UI panels in a sandboxed iframe → **WP-62**
- [x] Advanced checks: request smuggling (CL.TE, TE.CL, H2 downgrade, client-side desync), web cache poisoning and
  deception, DOM XSS through browser instrumentation, race conditions, OAuth/OIDC misconfiguration → **WP-63**
- [x] Opt-in SQL injection fingerprint, proof only (DBMS, version, database, user) → **WP-83**; [x] tamper transforms for filters → **WP-83**

### M8 Teams, containers, engines and the TUI

- [ ] Multi-user hardening: OIDC sign-in, per-project permissions, collaboration (shared projects, live updates);
  builds on **WP-30**; delivered by **WP-64**
- [ ] An in-container browser streamed into the web UI over CDP screencast (for container mode) → **WP-65**
- [ ] Lightpanda as an opt-in fast crawler engine that falls back to Chromium when a page breaks → **WP-66**
- [ ] Track Servo as an embeddable pure-Rust engine → **WP-66**
- [ ] `bosun-tui`: a ratatui client over the same API (uses `bosun-client`, **WP-14**); delivered by **WP-67**
- [ ] Encrypted projects (in-app encryption, not SQLCipher: **WP-29**) and an encrypted credential vault for auth
  configs; delivered by **WP-68**
- [ ] Reverse-proxy mode, WireGuard or local capture, and a TLS key log file → **WP-78**
- [ ] Optional, off-by-default AI assistance → **WP-86**

### Release and packaging (from the first public release onwards)

- [ ] Finish the name check for Bosun: the name is kept (decided 2026-11-23, crate `bosun-dast`, npm `@macleodtech`).
  Still to do: look up the pending BOSUN Class 9 filing (serial 98940487) and pick a domain (the crates are
  never published; the GitHub repos with this name are unrelated: an old monitoring tool and a small agent
  orchestrator). No Burp, Collaborator or ZAP branding anywhere. → owner task, Phase 3
- [ ] A release workflow: tagged builds for Linux, macOS and Windows (x86_64 and aarch64), multi-arch images for
  Docker and Podman (**WP-24**), a CycloneDX SBOM, cosign-signed images and artifacts, checksums, release notes;
  delivered by **WP-69**
- [~] Desktop installers (AppImage/deb/rpm, dmg and an NSIS setup are built unsigned in the release workflow, winget template written; left: MSIX, code signing and notarisation): **WP-22**
- [ ] Auto-update for the desktop app, signed, off by default in managed environments: **WP-22** (designed in `docs/desktop-updates.md`; needs the owner's approval of a dependency)
- [~] A docs site (first pages built in CI, not yet published): getting started, CA and browser setup, container deployment behind a reverse proxy, the API
  reference (OpenAPI generated from code with `utoipa`, **WP-13**), writing checks and plugins; delivered by **WP-70**
- [ ] A migration guide from Burp and ZAP (shortcut equivalents, importing projects and history) → **WP-71**

### Quality, performance and security work (continuous)

- [ ] Throughput and latency benchmarks (criterion) and tracked image sizes feed the footprint budgets in CI → **WP-28** (the WP-27 store benchmarks are in)
- [ ] `cargo-fuzz` targets: the HTTP parser, the WebSocket frame parser, decoders and decompression, the scope
  rule compiler, the YAML check loader, the plugin host boundary → **WP-36**, then each package that adds a parser
- [ ] Scanner benchmarks against OWASP Juice Shop, DVWA, WebGoat, VAmPI/crAPI and the OWASP Benchmark, comparing
  detection rate, false positives, scan time and peak memory with ZAP on the same targets → **WP-72**
- [ ] A weekly scheduled CI run (already configured) and the SBOM published with each release → **WP-69**
- [ ] A security review before each milestone ships: threat model updated, new endpoints checked for role
  checks and audit entries → every phase gate
- [ ] Accessibility and keyboard shortcuts across the UI (Burp-compatible where sensible) → **WP-73**

### Housekeeping

- [ ] Re-enable the macOS test job (add `macos-latest` to `windows.yml`, which now holds the Windows run), paused 2026-11-23 because
  GitHub's macOS runners queue or cancel often and made unrelated PRs fail. Do it before the v0.2 gate, which needs
  macOS builds → **WP-09**, **WP-69**
