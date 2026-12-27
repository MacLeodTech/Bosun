# Testing

Everything below runs in CI (`.github/workflows/ci.yml`). Run the same things locally before pushing:
`scripts/preflight.sh` runs the cheap checks CI fails on (fmt, clippy, `cargo doc` with warnings as errors, `cargo deny`,
`cargo machete`, the web checks, `actionlint`) for what your diff touches, and `scripts/preflight.sh --full` adds
`cargo test` and, when `web/` or `e2e/` changed, the Playwright suite. It builds with two jobs by default
(`CARGO_BUILD_JOBS`).

| Kind | Where | Run it |
|---|---|---|
| Unit and integration tests | `crates/*/src`, `crates/*/tests` | `cargo test` |
| Property tests (`proptest`) | the `properties` module inside the unit tests of `bosun-scope`, `bosun-model` and `bosun-proxy` (`ws.rs`) | `cargo test` |
| End-to-end (Playwright) | `e2e/` | `cargo build -p bosun -p bosun-lookout -p bosun-testbed`, then `cd e2e && npm ci && npx playwright install chromium && npm test` |
| Layout model, tokeniser, pretty-printer, diff, hex helpers (`node --test`) | `web/tests/*.test.ts` | `cd web && npm test` |
| Fuzzing (`cargo-fuzz`) | `fuzz/` | `cd fuzz && cargo +nightly fuzz run <target> -- -max_total_time=30` |
| The container recipe of `docs/ci.md` (the image scans the testbed, exit 2 and SARIF) | the `image` job in `ci.yml` | `docker build -t bosun:ci .`, run `target/debug/bosun-testbed`, then the `docker run ... scan` line |
| The interactsh client against a real `interactsh-server` v1.4.1 | `crates/bosun-oast/tests/interactsh_live.rs`, the `interactsh-live` job | the command in the file's header, with `BOSUN_INTERACTSH_URL` set |
| Docs (`cargo doc`, warnings are errors) | all default members | `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --locked` |
| Unused dependencies (`cargo-machete`) | every `Cargo.toml` | `cargo install cargo-machete --locked && cargo machete` |
| The workflows themselves (`actionlint`, `zizmor`) | `.github/` | `actionlint` and `zizmor .` (settings in `.github/zizmor.yml`) |
| The docs site (`scripts/build-docs.py`, standard library only; fails on a broken link) | `docs/`, `docs/openapi.json` | `python3 scripts/build-docs.py docs-site` |
| Line coverage (`cargo-llvm-cov`, reported not enforced) | the default members, on main and weekly | `cargo llvm-cov --summary-only` |

## Property tests

They state rules that must hold for any input: scope matching (excludes win, `*` covers exactly one label, the query
string never changes the answer, an empty scope contains nothing), raw HTTP messages (serialise then parse gives the
same message; bare LF equals CRLF), and the WebSocket frame parser (any chunking gives the same frames; the record
limit holds). When proptest finds a failing case it writes `proptest-regressions/` next to the crate: commit that
file together with the fix.

## Front-end unit tests

`web/tests/` holds plain node tests (no framework) for the pure code: the dock layout model (`layout.ts`), the syntax
tokeniser (`highlight.ts`), the pretty-printer (`pretty.ts`) and the diff (`diff.ts`). They are property-style: seeded
random walks over every layout operation, and random and pathological input for the tokeniser, which must never throw,
must give back exactly the text it was given, and must stay linear. The tokeniser parses untrusted input, but it is
TypeScript, so these tests stand in for a `cargo-fuzz` target; a Rust port would need a real fuzz target.

`follow.test.ts` pins when History may show new rows by itself (`lib/follow.ts`): never under the pointer, while paused,
while scrolled away from the newest end, or while sorted.

## End-to-end

The suite starts the `bosun` binary (`BOSUN_BIN` overrides the path) with a throw-away data directory and a small
stand-in "hostile" site (`e2e/target.ts`), then drives the UI in Chromium: first-run setup, sign-in, scope editing,
live history, intercept edit/forward/drop, the Repeater (send, diff, groups, out-of-scope refusal), the viewer (a 256 KiB-class JSON body is pretty-printed, windowed, searchable and scrolls, the Changes diff, header filters, the render view's colour scheme), pop-out windows (a panel moves out, follows the selection and returns), the dock (layout survives a reload, a corrupt layout falls back, keyboard and mouse docking, a background panel ignores keys, saved and imported layouts), and the check that the render view cannot run a hostile page's script. The
ports are 18080 (proxy), 18090 (UI) and 18099 (target); override with `BOSUN_E2E_PROXY_PORT`, `BOSUN_E2E_UI_PORT`
and `BOSUN_E2E_TARGET_PORT`. A failed CI run keeps the Playwright traces as an artifact.

Global setup also starts a real Lookout (`bosun-lookout`, loopback listeners on 18180 to 18190, a key made by `keygen`) and the
testbed binary with its blind SSRF (`/fetch`) pointed at Lookout's HTTP listener, so the out-of-band tests (Scans settings and
callbacks, Repeater tokens, Intruder OAST payloads, the flow's callbacks) run end to end. Issue trackers are driven against a
stand-in tracker and token endpoint started by the test (`e2e/tracker.ts`, port 18097). The Spider's "Use a real browser" test
uses `BOSUN_BROWSER`, else the Chromium Playwright installed (the engine runs it with `browser.no_sandbox`), and is skipped when
there is none; the "no browser" answer is checked against a second engine started with `BOSUN_BROWSER` pointing nowhere
(ports 18081 and 18091). Binaries: `BOSUN_BIN`, `BOSUN_LOOKOUT_BIN`, `BOSUN_TESTBED_BIN`.

The suite also scans every main view, menu and dialog with axe-core (`@axe-core/playwright`, WCAG 2.0 to 2.2 A and AA plus best practices, both themes; a new violation fails the run) and audits accessibility in both themes (names, ARIA references, duplicate ids) and drives the dock, palette,
menus and list by keyboard alone. Performance at 100,000 rows is not a CI test (it takes minutes); the method used for
Phase 5 was: send 100,000 requests through the proxy in batches of 500 with a pause (a faster burst is not fully
recorded), open History, load every page, then time scrolling, key presses, select all, a filter and live tail with a
`PerformanceObserver` for long tasks. Keep `flows` and the selection arrays `$state.raw`: a deep proxy per row is what
made the first measurement slow.

The render-sandbox test has two layers on purpose. The `sandbox=""` attribute assertion guards the sandbox itself.
The call-back assertion guards the outcome (no script, event handler or `javascript:` link of the page runs); the UI's
CSP, which the `srcdoc` inherits, would stop inline script even if the sandbox were weakened, so the attribute
assertion is what fails first.

## Fuzzing

| Target | What it feeds |
|---|---|
| `http_messages` | raw requests and responses (parse, serialise, parse again must agree) |
| `raw_framing` | the raw engine's parsers: HTTP/1.1 to HTTP/2 conversion, chunked scanner (same answer however reads are split), `Content-Length` rewrite (idempotent), WebSocket and HTTP/2 frames (round trip), HPACK blocks (no panic), redirect resolution |
| `codec` | the Decoder and Comparer: every decoder on arbitrary input (no panic, output within the limit), smart decode, and a diff that rebuilds both sides |
| `ws_frames` | a WebSocket byte stream cut into arbitrary pieces |
| `decode_body` | stored, compressed bodies (the decompression limit and the size check must hold) |
| `scope_rules` | scope host patterns and path regexes (compile and match) |
| `rewrite_rules` | match-and-replace rules applied to messages |
| `history_query` | the history query language: parse (total, spans valid), compile (one parameter per `?`), then run against a real project (no SQL error) |
| `engage` | the engagement scanners (comments, scripts, references, parameters), the target analysis (bounded, never panics) and the CSRF page builder: bounded, offsets valid, no markup from the request in the page |
| `engage` | the engagement scanners (comments, scripts, references, parameters) and the CSRF page builder: bounded, offsets valid, no markup from the request in the page |
| `import_formats` | the importers (OpenAPI/Swagger JSON and YAML, GraphQL introspection, Postman, HAR, URL list, Burp XML): no panic, bounded, every item an absolute http(s) request whose header lines cannot be split |
| `curl_parse` | the pasted-curl parser: no panic, bounded, every request an absolute http(s) URL, headers that cannot be split and carry no framing header, a refused command yields no request. Seeds in `fuzz/seeds/curl_parse` (the ported Yaak curl corpus plus past finds) are copied into the corpus before the run |

Pull requests and main only check that the targets still compile; the weekly run fuzzes each for 10 minutes. A crash prints the input in the job
log. Reproduce with `cargo +nightly fuzz run <target> <path-to-input>`, fix it, and add a regression test next to the
parser (the first find, the status line `HTTP/2 024`, is `a_status_below_100_is_written_with_three_digits`).
New parsers of untrusted input get a target (the roadmap requires it).


## The pipeline

`ci.yml` runs on pull requests, on main and weekly. Notes for working on it:

- **Caching.** Rust jobs keep the registry and `target` with `actions/cache`, per job and per `Cargo.lock` (incremental
  builds and debug symbols are off). Only runs on main save these; a pull request restores main's and saves nothing,
  because a few branches' copies were enough to fill the repository's cache allowance and evict everyone's. The weekly
  fuzz jobs also keep the installed `cargo-fuzz` and, per target, the corpus, so each week starts from what the last
  one found. Nothing a pull request writes is restored by a release build.
- **What runs for a pull request.** The always-on jobs are the cheap checks (fmt, web, deny, docs, hygiene), the
  `rust` job (fmt, clippy, test) and CodeQL. The `changes` job picks the rest from the files the pull request touches:
  The footprint runs for Rust changes, the container images (and Trivy) for image, `bosun`,
  `bosun-lookout` or web changes, `legacy-tls` for `bosun-http` or the testbed, the live interactsh test for
  `bosun-oast`, the browser sandbox job for `deploy/` or the browser crates, the desktop build for `bosun-desktop` or
  the web UI, the end-to-end suite for web, e2e or any crate, and the fuzz-target build for the crates the fuzz
  workspace uses. A
  docs-only pull request runs only the cheap checks. A change to `ci.yml` or `rust-toolchain.toml` runs everything.
  Pushes to main, the weekly run and releases run all of these, so a skipped job is caught after the merge at the
  latest. The fuzzing itself runs only weekly, or when the workflow is started by hand. A skipped job counts as passed for a required check.
- **Windows tests** are not part of a pull request: the `windows` workflow (`windows.yml`) runs them every night at
  03:17 UTC and on demand (Actions tab, Windows tests, Run workflow, on any branch). They take about 26 minutes, so a
  Windows-only break is found within a day rather than on the pull request. Run them by hand before a release or
  after a change to path, process, socket or file-permission handling.
- **Cancelling.** A newer push to a pull request cancels the older run. Runs on main, tags and the schedule never are.
- **Time limits.** Every job has `timeout-minutes`; a hung browser or fuzz job stops in minutes, not hours.
- **A crash or a failed e2e run keeps its evidence:** the fuzz input (30 days), the Playwright traces and the engine's
  own output (`bosun-server.log`, 7 days).
- **Coverage** is in the run summary of the main and weekly runs, and `lcov.info` is kept as an artifact. There is no
  floor yet; set one once the trend is known.
- **OpenAPI drift** is a test (`cargo test -p bosun-api --test api openapi`), so it fails in the `rust` job; the
  generated TypeScript types are checked in the `web` job.
- **Not covered, on purpose:** macOS tests (paused; the release job still runs each built
  binary with `--version`), and a second toolchain (`rust-version` equals the pinned 1.100.0).
- **Allowed actions.** The repository may run only GitHub's own actions and a short list (`docker/*`, Trivy, cosign).
  A new third-party action is refused before any job starts (the run ends in `startup_failure`); download a release and
  check a pinned SHA-256 instead, as the cargo-deny, actionlint and zizmor steps do.
