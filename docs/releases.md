# Releases and finished work

What has been delivered, moved here from `roadmap.md` once it landed. `roadmap.md` lists only what is still to do.

**v0.5.0 was released on 2026-12-10.** It adds YAML request checks, callback-capable ones included (WP-54), with
Nuclei template import (`bosun check import`, an import box on the Checks screen) and per-insertion-point requests;
blind XXE variants (WP-55); saved login macros by name, token refresh and recorded browser logins (WP-56); AI explain,
test ideas and check drafting with a token cap, a never-send block and redaction (WP-86; opt-in, nothing is sent unless
you ask); guided device setup with a QR code (WP-78); the shared viewer rollout (WP-80); more cache, smuggling, OAuth
and race checks (WP-63); `bosun scan --ignore-robots` and `--exclude`; and the first live scanner benchmark run
(`docs/benchmarks.md`). Fixes: the capture user pattern accepts the usernames the OS allows; `bosun doctor` never
creates a key; a sealed CA with no key file next to it is now an error on `serve` instead of a silent new key; the
reuse test skips where `127.0.0.2` cannot be bound (macOS); the desktop shell shows the engine's last error in a notice
window instead of closing with no message (adds the `data-url` crate). Checked by hand on Windows: `install.ps1`, `bosun
run`, Open browser, and the desktop installer, uninstall and keychain. Known: `bosun completions` overflows the stack in
a Windows debug build (the release binary is fine). The installers are still unsigned.

**v0.4.0 was released on 2026-12-08.** It adds the plugin host and SDK (WP-61, WP-62: WASM plugins, `bosun plugin
list|trust|reload|approve`, plugin memory counted against the memory budget), portable mode, `bosun run` (one command
through Bosun with nothing changed on the machine) and the docs that lead with them (WP-88 to WP-90), the reverse
listener form and an opt-in TLS key log for the tool engine (WP-78), and the UI overhaul round 2 (rail, tabs,
rebindable shortcuts, themes, density, scope chip, curl paste, Repeater editing). Fixes: the scanner drop, and a
silent vault-list failure in AuthMatrix, Spider and Discover. Dependency updates include `serde_json` (RUSTSEC-2026-0649
and -0650) and serde 1.0.230. Platform checks now run `bosun run` on macOS and Windows runners; on Windows `curl.exe`
uses schannel and ignores the per-run CA variables, so pass `--cacert` (see "What it cannot do" in
`docs/site/proxy-and-ca.md`). The installers are still unsigned.

**v0.3.0 was released on 2026-12-03.** It adds the desktop app and its installers (WP-19, WP-22; unsigned), the Chrome
for Testing download (WP-21), per-OS local capture plans and the reverse proxy mode (WP-78), encrypted projects
(WP-29), the SQL injection DBMS hints (WP-83), the new docs site (WP-70) and platform checks on macOS and Windows
runners. Fixes: the proxy no longer sends a `Host` header on an HTTP/2 upstream request, which made Google-hosted
targets unreachable; Open browser is in the top bar and starts with address-bar search suggestions off; the account,
proxy and encryption minimum length is 8 characters (was 12); the startup banner has no stray blank line.

**v0.2.0 was released on 2026-11-28** (rc.1 the same day). It ships the CLI, the Docker and Podman images and binaries for
Linux, macOS and Windows on x86_64 and aarch64, with a CycloneDX SBOM, `SHA256SUMS` and keyless cosign signatures. It
went out without the desktop shell (WP-19), the docs site (WP-70) and the browser download (WP-21); the roadmap lists
them as carried over. Everything below is on `main`. Work packages (WP-nn) keep their numbers, so the roadmap's "Depends on" column still refers to them.

Newest first. Each entry keeps the work package's original brief (why, do, done when) and its "Done" note.

## WP-63: smuggling is confirmed by a request that is read as two (2026-12-10)

- **Request smuggling, CL.TE:** after the two hangs, at medium strength and up, the check sends a `POST` whose body is
  an empty chunk followed by the start of a request for `/bosun-smuggle-<marker>` (`Content-Length` covers all of it),
  and on the same connection a `GET` of the page. If that `GET` is answered as the missing path is (the statuses of
  the page and the missing path are measured on their own first and must differ), twice in a row, the finding is
  "HTTP request smuggling", certain, and its detail says confirmed. Otherwise it stays "Possible ...", firm, timing
  only, as before. Low strength and TE.CL stay timing only (a half-read request can take someone else's bytes on a
  shared back-end connection). The probes use `Shared::send_chained` (a kept connection) and `Req::framing_probe_open`.
- Testbed: the `ClTe` and `ClTeObfuscated` servers keep the connection open for a request that does not ask to close
  it, and hand the bytes the back end did not read to the next request on it; `/bosun-smuggle-*` is a 404.
- Test: `smuggling_is_confirmed_by_a_request_that_the_back_end_reads_as_two` (CL.TE and the obfuscated server are
  confirmed; low strength and TE.CL are not).

## WP-63 polish: cache, smuggling, OAuth request and counter race checks (2026-12-09)

- **Cache deception:** after the `/<marker>.css` suffix, above low strength also `;<marker>.css`, `%2f`, `%0a` and an
  encoded dot-segment (`%2f%2e%2e%2f`) suffixes (`Req::with_raw_path_suffix`); the finding names the variant. The
  testbed's `/profile` answers for the delimiters only (an extra segment is a 404).
- **Cache poisoning:** six unkeyed headers instead of three (`X-HTTP-Host-Override`, `X-Original-Host` and
  `Forwarded: host=` added); one at low strength. Testbed: `/cached-alt`.
- **Request smuggling:** four CL.TE probes with an obfuscated `Transfer-Encoding` (`xchunked`, a space before the
  colon, a tab before the value, a second header) after the plain ones, above low strength. Each costs one request
  unless the server hangs on it. Testbed: `Framing::ClTeObfuscated` (a strict front end, a lenient back end).
- **`active-oauth-authorization`** (new, on by default like the redirect check; GET with `response_type` and
  `client_id` that is answered by a redirect carrying a code or token): no `state` (medium, CWE-352); no PKCE, or a
  `code_challenge` that can be left out (low and medium, CWE-345); and above low strength `response_type=token`
  honoured for a client that asks for `code` (low, CWE-757). A request the server refuses reports nothing. Testbed:
  `/oauth2/authorize` and `/oauth2-safe/authorize`.
- **Race:** a request that is never refused is now checked as a counter: two requests in a row must raise a number in
  the answer by exactly one (nothing else may change), and repeated values among the burst's answers are a lost
  update (medium, CWE-362). Testbed: `POST /likes` (lost updates) and `/likes-safe` (atomic).
- Tests in `bosun-active/tests/core_checks.rs`, one per item, each with a quiet twin.

## WP-72 (partly): first live scanner benchmark run (2026-12-09)

The `bench/` harness ran live for the first time: Bosun and ZAP 2.17.0 against Juice Shop, DVWA (signed in), WebGoat
(signed in) and VAmPI (OpenAPI), with hand-written ground truth for all four. Results are in `docs/benchmarks.md`:
detection 0/4, 3/8, 0/8 and 1/1 for Bosun against 0/4, 7/8, 0/8 and 0/1 for ZAP, with Bosun using 32 to 199 MiB and
seconds against ZAP's 1.0 to 1.9 GiB and minutes. The honest reading is that Bosun's headless crawl reaches nothing on a
single-page app and misses DVWA's SQL injection, command injection and reflected XSS. Later the same day the OWASP Benchmark ran for Bosun (86/1415, 0 false positives); `bosun scan` had silently cut a big crawl to 2,000 targets, so it now scans in batches of 2,000. Then added (re-measured 2026-12-14: Benchmark 264/1415, 0 false positives): `active-xpath-injection` and `active-ldap-injection` (error and true/false proofs), cookies the server sets tested as insertion points, and `max_requests` defaulting to no limit (0). `bosun scan --sarif` now merges the SARIF of every batch (it had kept the last one only), and the bench harness crawls up to 5,000 pages by default. Not done: ZAP on the Benchmark and
crAPI; WP-72 stays open for them. Added to the product: `bosun scan
--ignore-robots` and `--exclude TEXT` (crawl option `exclude`, API field `exclude` on `POST /crawl`), each with a test.
Harness fixes: cgroup peak memory, verified and retried logins, per-target error handling, ZAP API scans and stale
output removal.

## WP-72 (partly): the crawler follows forms with `action="#"` (2026-12-11)

The DVWA misses in the first benchmark run had one cause: DVWA writes its forms with `action="#"`, and the crawler's
`join` rejects fragment-only links (right for links), so `record_forms` dropped those forms and the SQL injection,
reflected XSS and command injection pages were never scanned. An action that is empty or only a fragment now means the
page the form is on. Regression test: a `action="#"` form in `crates/bosun-crawl/tests/spider.rs`. A scan of DVWA (signed
in, low) with the fixed debug build, outside the harness, now reports SQL injection on both pages, command injection and
reflected XSS, besides the three it already found. The published table in `docs/benchmarks.md` is not re-run yet.

## WP-54 leftovers and WP-86 leftovers: Nuclei import, per-insertion-point requests, test ideas, token cap (2026-12-09)

- **WP-54: importing a Nuclei template.** `POST /checks/import` (tester; audited `check.import`; `save: false` only
  converts), `bosun-client` `import_nuclei_check`, `bosun check import <file|-> [--dry-run]`, and an Import Nuclei
  template box on the Checks screen that converts and opens the result in the editor to read before saving. The
  converter (`bosun_checks::nuclei::import_yaml`) writes the check as YAML (the check types now derive `Serialize`) and
  reads it back with the loader before returning it. The stored check is a YAML active check: opt-in through
  `active-custom-yaml` or its own id, never on its own.
- **WP-54: per-insertion-point requests.** A request with `insertion-point: true` and 1 to 8 literal `payloads` runs
  once per insertion point of each request the scan reaches instead of once per origin (`yaml::run_point`); no
  `method`, `path`, `headers`, `body`, `{{variables}}` or interactsh parts. Documented in `docs/site/writing-checks.md`.
- **WP-86: test ideas.** `POST /ai/ideas/preview` and `POST /ai/ideas` (tester; audited `ai.ideas`), `bosun-client`
  `ai_ideas_preview`, `ai_ideas`, and a Test ideas button in the flow detail. The preview adds the (redacted) request to
  the response. Same byte cap, redaction, never-send list and caps as explain; the answer is plain text, never run, and
  any request it describes is made by the tester in the Repeater, through the gate.
- **WP-86: token cap.** `monthly_token_cap` in the AI settings (default 1,000,000; 1,000 to 1,000,000,000) beside the
  call cap; counted from the endpoint's reported usage, else four bytes a token; the input is reserved before sending
  so a call that would pass the cap is refused with 429 unsent. `GET /ai` and the replies carry `tokens_used`.
- **WP-86: CLI.** `bosun ai ideas <flow>` and `bosun ai draft [--finding N] [--description TEXT] [--to FILE]` print
  the preview and send only with `--send`; a draft is printed, never saved.
- **Tests.** `crates/bosun-checks` (insertion-point rules, import_yaml round trip), `crates/bosun-active/tests/custom_yaml.rs`
  (per-point run: found on the unescaped parameter only, opt-in), `crates/bosun-api/tests/checks.rs` (import: preview,
  refusal by name, saved, id taken), `crates/bosun-api/tests/ai.rs` (ideas, token cap), unit tests in `ai.rs`, and
  `crates/bosun/tests/client_cmds.rs` (`check import`, `ai` without an endpoint).
- **Left:** a CLI run of `ai ideas|draft --send` against a mock endpoint; a Playwright case for the import box and the
  Test ideas button; per-insertion-point requests have no `{{variables}}` or OAST hook.

## WP-56: saved login macros by name (2026-12-09)

Scan, crawl, discover and schedule request bodies take `session_macro: "<name>"` in place of a copied `session`: the
server looks the macro up (`GET /login-macros`) and runs the same checks and sign-in as for a `session`. Unknown name:
404; both fields: 422. Schedules keep the name and resolve it at each run. Tests: `crates/bosun-api/tests/session_macro.rs`.
Also added: a CLI test of `bosun ai ideas --send` and `bosun ai draft --send` against a mock model endpoint, and
Playwright cases for the Nuclei import box and the Test ideas button.

## WP-56: recorded browser logins (2026-12-09)

`POST /login-recordings` (tester; audited as `auth.record_login`) starts Bosun's own browser, opens a login page, types
the username and the password (a vault entry, opened on the server) into the first form with a password field,
submits it, and returns the requests the browser made. Every place the password appears (plain, percent-encoded, JSON
escaped, `+` for a space) is a `{{vault:ID}}`, `{{vault:ID|url}}` or `{{vault:ID|json}}` placeholder; `Cookie`,
`Authorization` and the browser's own headers are dropped; the answer also has a `draft` session (the last request that
sent the password as the login, and a suggested capture: cookies, or a token in a JSON body sent as a `Bearer` header).
A password that is still in a request in a form that cannot be replaced (base64 in a body, say) refuses the whole
recording (422), and one shorter than 4 characters is refused. The recorded requests are not stored as flows.
`GET /login-macros`, `PUT` and `DELETE /login-macros/{name}` keep reviewed macros in the project (the same shape as a
scan's `session`; checked as a scan checks it; at most 50; saves and deletes are audited). New panel **Recorded
logins**: record, pick which request is the login, edit it, choose the capture and expiry rules, save by name.
Code: `bosun-browser` has `BrowserPage::login` (CDP driver and mock) and `login::LoginFill` (whose `Debug` prints
nothing); `bosun-auth` has `record` (`record`, `Secret`, `RecordedRequest`, `Recording`); `bosun-client` has
`record_login`, `login_macros`, `put_login_macro` and `delete_login_macro`. No new dependency (`bosun-auth` now uses the
workspace's `serde_json`).
Tests: `bosun-auth` `record` unit tests (form, JSON and plain forms, a secret that is a piece of the placeholder text,
base64 refused, short secrets refused, static loads skipped, nothing of the secret in the serialised recording);
`bosun-browser` driver tests (the credentials reach the page as string literals, the form's POST is reported, a page
without a password field is an error, an out-of-scope login page is not loaded); `bosun-api` `loginrec` unit tests (a
scripted engine: the password is in neither the recording nor the draft, the gate refuses an out-of-scope page, an
unreplaceable password is refused) and `tests/loginrec.rs` (save, list, delete, roles, audit, no secret in the list, the
project file or the audit log); the client coverage test; an e2e test of the panel.
Left: a run against a real browser (the CDP script that fills the form is only tested against a scripted transport);
logins that need a page-load token (CSRF) or several steps, a second factor, or fields that are not the first
username-then-password pair; a saved macro cannot yet be chosen by name in a scan or crawl body (copy its `session`);
no `bosun` subcommand.

## WP-56: logins that need a token from the login page (2026-12-10)

A `session` may carry `prefetch`: `{ "request": { "url": ... }, "pattern": "<regex with one capture group>" }`. Before
every sign-in the session sends that request (a `GET` unless it names a method), reads the first capture group of
`pattern` from the answer and puts it into the login request where it says `{{token}}`, `{{token|url}}` or
`{{token|json}}`. The cookies the page sets go with the login request. A page without a match, or a token that is
empty, over 4 KiB or has a line break, ends the sign-in with the reason and is not retried. Code: `bosun_auth::Prefetch`
and `Session::with_prefetch`, `PrefetchSpec` in `bosun-api`. The testbed gained `GET` and `POST /csrf/login`. Tests:
`bosun-auth` `tests/prefetch.rs` (signs in with the token, fails without it, a missing token is not retried) and a
`fill_token` unit test, and `bosun-api` `tests/session.rs` (the scan signs in through the API; a pattern with no match
fails the scan; one with no capture group is a 400). No new dependency.
The Scans and Spider pages have two optional fields under "Sign in first" (token page URL and token pattern, shown when
a login is typed rather than a saved macro); the form sends them as `prefetch` (`web/src/lib/loginsession.ts`, with unit
tests, and an end-to-end case that checks the request the form sends).
Left: a login with several steps, a second factor, or a token read from a response header; the recorder does not
suggest a prefetch yet (it would have to spot a hidden token field in the recorded login), and a saved macro cannot be
edited to add one in the UI; no `bosun` subcommand.

## WP-80: viewer rollout to Intruder results and Findings (2026-12-09)

- The Intruder results list and the Findings panel show the selected flow's request and response in the shared
  viewer (`MessageView`, which wraps `CodeView`), through a new `web/src/components/FlowMessages.svelte` that loads a
  flow the way the History detail does (head and first page, more on demand). Target content stays text in the
  viewer, never markup. e2e: `e2e/tests/05-history.spec.ts` (the Intruder and Findings tests).


## WP-86: optional AI assistance, first slice (2026-12-09)

- **What it is.** An admin saves a model endpoint (Settings, AI assistance: OpenAI-compatible such as Ollama or
  llama.cpp, or Anthropic; local or remote; the key is a vault entry), a model, a monthly call cap (default 50) and a
  byte cap per call (default 32 KiB). With none saved the feature is off: the button is absent and the engine makes no
  AI connection. With one, a tester gets "Explain with AI" on an open request: the preview shows exactly what will be
  sent (request line, headers, start of the body, secrets redacted, the fixed instruction), editable, and Send sends
  that text. The answer is shown as plain text and never rendered as HTML or run.
- **API.** `GET`/`PUT /ai` (viewer / admin, audited `ai.update`), `POST /ai/preview` and `POST /ai/explain` (tester,
  audited `ai.explain` with bytes and a hash), `bosun-client` methods `ai`, `put_ai`, `ai_preview`, `ai_explain`. The send
  goes through `Gate::restricted_to` the endpoint host; 409 when not configured, 413 over the byte cap, 429 at the call
  cap. `trackers::Req` gained an `extra` header list for `x-api-key`.
- **Tests.** `crates/bosun-api/tests/ai.rs` (nothing sent and no connection while unconfigured; settings checks and
  roles; preview equals the bytes on the wire; seeded secrets redacted; the call cap and byte cap hold; audit holds no
  key or text; Anthropic headers; the gate refuses a loopback name), unit tests in `ai.rs`, and
  `e2e/tests/13-ai-explain.spec.ts` (button absent until configured, preview, send, hostile answer shown as text, cap).
  Threat model: "Optional AI assistance".
- **Left in WP-86:** test ideas, a CLI subcommand and a token cap: done, see the entry above.

## WP-86: never-send block, check drafting, call timeout (2026-12-09)

- **Never send to a model.** The AI settings gained `never_send`, a list of host rules (the scope rule shape: host
  glob, optional scheme, port, path). Every AI call refuses a flow or finding on a matching host (403, audited, nothing
  sent, not counted against the cap), and refuses any text that names a listed host (a literal host, or the suffix of
  a `*.` rule), so typed or edited text cannot get around it. Only an admin changes the list, and each change is
  audited as `ai.never_send` with the list before and after (as well as inside `ai.update`). Settings, AI assistance
  has a "Hosts never sent to a model" box. It is a list inside the AI settings, not a field of the scope itself: the
  scope format is shared by every tool.
- **Check drafting.** `POST /ai/draft/preview` and `POST /ai/draft` (tester): from a finding and/or a description,
  the preview shows the finding text and the redacted response of its flow; Send returns YAML. The draft goes through
  the same loader as a hand-written check and is returned with `valid` and the error; it is never stored or run. The
  Issues panel has "Draft a check with AI": an editable draft and a separate "Save as a check" press (the ordinary
  `POST /checks`). Audited as `ai.draft` (bytes and hash). It shares the byte cap, call cap, gate and refusals with
  explain.
- **Call timeout.** `timeout_secs` (default 30, 1 to 900) bounds the whole call and the wait for the first byte, so a
  slow local model can be given minutes. Other tracker and notification calls keep their own 30 s and 15 s.
- **Tests.** `crates/bosun-api/tests/ai.rs` (blocked host on preview, explain and both draft calls with no call
  reaching the mock; typed text naming a blocked host; audit of changes; admin only; timeout against a server that
  never answers; draft validated, shown, not stored, saved only by `add_check`; a hostile draft is invalid text) and
  the second test in `e2e/tests/13-ai-explain.spec.ts`. Threat model: "Optional AI assistance".

## WP-78: guided phone and emulator setup (2026-12-09)

- **Phone & emulator setup panel** (rail, "capture" group; command `Open Phone & emulator setup`). Shows the proxy
  address, the per-device proxy for iPhone and iPad, Android phone, Android emulator (`adb reverse` and the
  `http_proxy` setting, or `10.0.2.2`) and iOS Simulator (`networksetup`, `xcrun simctl keychain`), the CA address
  (`http://bosun/`, a page the proxy serves itself) with its fingerprint, and a connectivity check that waits for a new
  proxy flow and shows it. It reads `/proxy`, `/ca` and `/flows`, and `GET /ca/qr` (added the same day): a QR code of
  `http://bosun/` made by the `qrcodegen` crate (approved 2026-12-09; MIT, no dependencies of its own) and sent as SVG
  path data that the panel draws inline, so it stays inside the CSP. Read-only, viewer role, nothing to audit.
- Docs: `docs/site/phones-and-emulators.md`. Tests: `web/tests/guidedsetup.test.ts`, `e2e/tests/devices.spec.ts` (own
  engine; steps per platform, the loopback note, the check seeing a test client), and a proxy test that the CA fetch is
  not recorded while the next request is. Threat model: "Guided device setup".
- **Also:** `[workspace.lints.cargo] unused_dependencies = "allow"`: the `openssl-src` build-dependency of `bosun-http`
  and `bosun-testbed` is deliberately unused by code (it only unifies features), and the new cargo lint flagged it.
  `cargo machete` still checks for unused dependencies.
- **Left in WP-78:** a scan with a real phone (owner); WireGuard is not planned.

## WP-54 and WP-55: YAML active checks (with callbacks) and wider blind XXE (2026-12-09)

- **WP-54: checks written in the YAML language now run.** A check with a `requests` section can be stored
  (`POST /checks` no longer insists on `passive`; an active check's id may not be a built-in active check's id) and a
  scan runs it: once per origin the scan reaches, each request template expanded (`{{BaseURL}}`, `{{RootURL}}`,
  `{{Hostname}}`, `{{Host}}`, `{{Port}}`, `{{Scheme}}`), every request through the scan engine's `send` and so the scope
  gate, the request cap, pause and stop. The URL after expansion must still begin with the target's own origin followed
  by `/`, `?` or nothing, so a variable cannot move a request to another host. Opt-in: a scan runs them only when `checks` names `active-custom-yaml` (every enabled stored active check) or a check's own
  id (only it); with nothing named they stay quiet. A check's rule is its own id. `bosun_active::Options::custom` is built by the API from the
  project's enabled checks; schedules use them too.
- **`{{interactsh-url}}` and `interactsh_protocol` / `interactsh_request` matchers.** A request that carries the
  variable gets a fresh host from the scan's OAST session (WP-59) with its own tag. A request with an interactsh
  matcher is not judged when the answer arrives: it waits and is matched against the interaction that the tag names, so
  a callback proves only the request that carried it. A check that needs a callback does not run in a scan without an
  OAST server (quietly when nothing is named, a 400 when named). Files: `crates/bosun-active/src/yaml.rs`,
  `crates/bosun-api/src/scan.rs` (`custom_active`), `crates/bosun-api/src/checks.rs`.
  Tests: `crates/bosun-active/tests/oast.rs` (a YAML check is proven by the testbed's blind `/fetch` through a real
  Lookout and the `-safe` twin is quiet; a plain YAML check runs without OAST and a hooked one does not; a request that
  would leave the origin is not sent), `crates/bosun-api/tests/scan_oast.rs` (stored through the API, run in a scan,
  not run without a server).
- **WP-55: wider blind XXE.** Above low strength `active-xxe-oast` also sends an XInclude (`xxe:oast-xinclude`), an
  external DTD (`xxe:oast-external-dtd`) and, for a JSON or form request, the same request as XML with an external entity
  (`xxe:oast-content-type-switch`), besides the entity and parameter-entity forms. Testbed targets each with a `-safe`
  twin: `POST /blind-xml-xinclude`, `/blind-xml-dtd`, `/api/convert-blind`. Test: `wider_blind_xxe_variants_...` and
  `low_strength_blind_xxe_sends_only_the_entity_form` in `crates/bosun-active/tests/oast.rs`.
- **Left:** the Nuclei importer is still library-only (no command or screen), and the UI has no editor hint for active
  checks; a YAML check runs once per origin, not per insertion point.

## WP-56: token refresh calls (2026-12-09)

`session.refresh` on a scan or crawl (`request`, `capture`) renews an ended session with a refresh request instead of
signing in again: it goes out with the session's current `Cookie` and `Authorization` headers, what it captures replaces
the same cookie (by name) or header, and the credentials are not sent. A refresh that fails falls back to the sign-in
(which keeps its own rules: one failed sign-in is final, at most 25 sign-ins and 25 refreshes). `bosun-auth` has
`RefreshMacro`, `Session::with_refresh` and `Session::refreshes`. The testbed gained `remember=1` on `POST /login` (sets
an `rt=` cookie), `POST /auth/expire-access` and `POST /auth/refresh`. Tests: a scan of the logged-in area stays logged
in through a refresh with one sign-in and one refresh; a failed refresh falls back to a sign-in; the API accepts a
refresh spec and refuses a missing vault entry in it. (Recording a login from the browser followed, see above.)

## WP-78: reverse listener form and the tool engine's TLS key log (2026-12-08)

- **Reverse listener form.** Settings, Listeners: a "reverse proxy to" field and a "keep the client's Host" box next to
  the existing add-listener row. With an upstream typed, the proxy login and "invisible" are disabled (the server
  refuses both with a reverse listener); the rows show "reverse proxy to URL" and "(client Host kept)". Errors from the
  server (a path in the upstream, a non-loopback address without allowed networks) show in the panel. e2e:
  `e2e/tests/listeners.spec.ts` (own engine): adds one through the form, a refused upstream with a path, the scope gate
  giving 403 until the upstream is in scope, the rewritten `Host`, keep-Host, and stopping it.
- **TLS key log for the tool engine.** `proxy.tls_key_log_tools = true` (CLI `--tls-key-log-tools`) makes
  `bosun_http::Engine` (Repeater, Intruder, the scanners, crawler, sequencer, session logins) write its TLS secrets to
  the same `tls_key_log_file`; it needs that file, is off by default and restart-only, and prints a second warning at
  start-up. `Engine::with_key_log`, `Proxy::tool_key_log`. Tests: `crates/bosun-http/tests/sni.rs` (secrets only with a log),
  `crates/bosun-proxy/tests/reverse.rs` (the tool log is the proxy's file, only when asked, and the switch alone fails
  start-up), a config unit test, and a CLI test. Not covered: the legacy OpenSSL path and Chromium's own connections.
  Threat model ("The tool engine's key log"), `bosun.toml.example` and `docs/site/proxy-and-ca.md` updated.
- **`ErrorState` for AuthMatrix, Spider and Discover: decided no** (see `docs/ui-overhaul-plan.md`). What was missing
  was the silent failure of the vault list read; the three panels now show it in their error line.
  e2e: `e2e/tests/vault-list.spec.ts`.
- **Left in WP-78:** guided phone and emulator setup (done 2026-12-09, above).

## Work package briefs moved from the roadmap (2026-12-07)

These packages are finished. Their briefs, with the notes written as they landed, were in `roadmap.md` and are kept here unchanged. Headings are one level lower than they were there.

### WP-62 slices, as recorded on 2026-12-04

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

#### WP-69 Release workflow · Phase 3 · M

- **Do:**
  - Tagged builds for Linux, macOS and Windows (x86_64 and aarch64), and multi-arch images for Docker and Podman
    (WP-24).
  - A CycloneDX SBOM, cosign-signed images and artifacts, checksums and release notes.
  - The weekly scheduled CI run publishes a fresh SBOM.
  - The signing set up here is reused for plugins and check feeds (WP-61).
- **Done when:** a test tag produces a complete, verifiable release.

#### WP-71 Migration guide from Burp and ZAP · Phase 9 · S

- **Do:** shortcut equivalents, and how to import projects and history (WP-60). No Burp, Collaborator or ZAP
  branding.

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


## UI overhaul, round 2 (2026-12-07, merged in PR #75, not yet in a release)

Plan: `docs/ui-overhaul-plan.md`. It replaces the open items of `docs/ui-ux-upgrade-plan.md`. Eight of the ten
packages are built; UI-0 is the owner's and UI-9 is half the owner's.

- **UI-1 Preferences, tokens, density.** Person preferences live on the server (`user_prefs`, `/me/prefs`, a fixed
  key list); device ones in localStorage per user. Density, font sizes, row heights, reduced motion and forced
  colours are tokens, not per-panel numbers.
- **UI-2 Rail and header.** A left rail with icons for every panel, a slim header (brand, project, scope chip,
  palette, layout menu, account menu).
- **UI-3 Tab strip.** Layout schema v2, pinned tabs, overflow that never covers the rail, a context menu that stays
  on screen.
- **UI-4 Shortcuts.** Rebindable, in a capture-phase listener, a request switcher on Alt+P.
- **UI-5 Toolbars and states.** `Toolbar`, `EmptyState` and `ErrorState`; error states with "Try again" in Issues,
  Technology, Organizer, Checks, Target, Projects, Vault, Scans and Rules; a "CA not trusted" strip fed by a new
  proxy counter (`client_tls_failures` in `/proxy` stats and the metrics).
- **UI-6 Scope label.** A named scope per project, `/scope/label` and `/scope/summary`, the header chip, CLI output.
- **UI-7 Repeater.** A curl parser (`/tools/curl/parse`, a `curl_parse` fuzz target with Yaak's MIT notice for the
  ported inputs), a params tab, curl paste, convert body, send history, reveal in History.
- **UI-8 Themes and layouts.** Dark, higher-contrast dark and light; the "Triage, stacked" preset; flip a pair.
- **UI-9 (partly).** Docs, History stability, axe in all three themes, and `BOSUN_E2E_SHOTS=1 npm test` in `e2e/`
  for 32 review screenshots (two fixes came out of them: narrow tabs and a clipped History header).
- **Tests.** 142 web unit tests and 95 e2e tests; Rust tests for the preference store, curl parser and handshake
  counter.

## Plugin host: loose ends (WP-61, 2026-12-08)

The last three open items of WP-61 are done, so the package has no open part.

- **CLI.** `bosun plugin list|trust|reload|approve` over the existing client methods (`plugins`, `plugins_trust`,
  `plugins_reload`, `plugins_approve`), with the usual `--json`, `--ndjson`, `--quiet`, `--server` and `--profile`.
  `list` prints a table (name, version, signature, what it asks for, what is approved, SHA-256, state and why it did
  not load); the three admin commands print the same table afterwards. `trust --key K...` replaces the keys (none
  clears them), `--allow-unsigned` turns the signature requirement off. `approve NAME --sha256 H --capability C...`
  needs the hash `list` showed (the server refuses a stale one) and withdraws the approval when no capability is
  given. Test: `crates/bosun/tests/plugin_cmd.rs` (list, trust, a bad key, a stale hash refused, approve, reload,
  withdraw, `--json`/`--ndjson`/`-q`).
- **Per-call cost: measured, no pool.** `Plugin::call` builds a fresh instance each time. Measured on the dev
  machine in a release build (`cargo test -p bosun-plugin --release --test examples -- --ignored --nocapture
  per_call_cost`, and the same with `--lib` for the minimal guest), 2,000 to 20,000 calls after a warm-up: **8.8 us**
  for the smallest possible guest (this is the floor: store, linker, instance, one alloc and one call), **80 us** for
  `payload-tools` `payload_generate` (109 KB module) and **257 us** for `header-audit` `passive_check` (111 KB module,
  a full flow base64-decoded and parsed inside the guest). Almost all of the larger numbers is the guest's own work,
  not instantiation. Even the slowest is about 4,000 flows a second on one core, far above what the proxy records, so
  an instance pool or a cached pre-instantiated instance is not added. A reused instance would also give up
  the guarantee that nothing leaks between calls. Revisit if a hook is ever called per request body chunk, or a
  plugin with a much larger start-up (data segments, a big initial memory) shows up in a profile.
- **Memory budget (WP-05).** A plugin's linear memory used to be capped per call (16 MiB, lowered by the manifest) but
  not counted against anything: any number of calls could hold their ceiling at once, outside the process's budget.
  Now `Plugin::with_memory_account` takes a `MemoryAccount`; the engine hands it the shared `MemoryBudget`. The store
  limiter (`Meter` in `bosun-plugin`) checks the plugin's own ceiling first, then reserves every byte of memory the
  instance gets (its initial memory at instantiation and each `memory.grow`) from the budget, and the reservations
  are released when the call ends. A refused grow returns -1 to the guest; a refused initial memory fails the call
  with `PluginError::OverBudget` ("the memory budget is spent"), which a hook treats like any failed hook (logged,
  skipped for that flow). `GET /plugins` now reports `memory_limit_bytes` for a loaded plugin (OpenAPI and
  `api-types.ts` regenerated). Tests: four in `bosun-plugin` (counted and given back, a spent budget refuses a plugin
  that is within its own limit, which failed before the change because nothing was counted; growth denied by the
  budget and released; the own ceiling still applies with budget to spare) and one in `bosun-api/tests/plugins.rs`
  against the real `MemoryBudget`. The `bosun_memory_used_bytes` metric includes plugin memory while a call runs.

## Plugin host (WP-61, 2026-12-03)

Owner decision (2026-12-03): the interpreter `wasmi` instead of `wasmtime`, as the better fit.

- **What it does.** `crates/bosun-plugin` loads a package (manifest, WebAssembly module, detached Ed25519 signature)
  and calls its hooks. No WASI. Host functions `log` and `http_request` only, each behind a capability the user
  approves. Requests go through `Gate::check` (source `plugin`) before anything is sent. Fuel, memory, output and
  request caps; the manifest can only lower them. Signatures cover the manifest and the module and are required or
  not by the user's trust settings. ABI version 1 is documented in the crate docs.
- **Tests (19).** Input and reply, an unlisted hook, fuel exhaustion, lowering and not raising limits, memory growth
  and a too-large initial memory, replies past the cap or outside memory, no WASI or undeclared imports, unapproved
  capabilities, in-scope requests reaching the sender, out-of-scope requests and the stop switch not reaching it,
  malformed and non-HTTP URLs, the request count cap, signatures (valid, missing, tampered module, swapped manifest,
  wrong key, garbage, required with no keys), bad packages, traps, no state between calls. A fuzz target,
  `plugin_package`, is in CI.
- **In the engine.** `<data>/plugins/<name>/{manifest.json,plugin.wasm,plugin.sig}` is read at start and on reload.
  `GET /plugins`, `PUT /plugins/trust`, `POST /plugins/reload` and `PUT /plugins/{name}/approval` (admin, audited)
  and Settings, Plugins. Signatures are required by default with no trusted key, so nothing loads until an admin
  acts; an approval is bound to the SHA-256 of the manifest and module. Four API tests cover the trust and approval
  flow, a replaced module becoming unapproved, signatures off but a wrong signature still refused, roles, bad input
  and plugins off without a directory.
- **Not done.** The hooks and SDK (WP-62); nothing calls a loaded plugin yet.
- **Note.** The interpreter is built with `portable-dispatch`: the default tail-call dispatch overflowed the stack in
  debug builds.

## Dependency review (2026-12-03)

`docs/dependencies.md` records a review of the direct dependencies. One change came out of it: `bosun-import` read
OpenAPI YAML with `serde_yaml_ng`, a fork of an archived crate, while `bosun-checks` already used `serde-saphyr`; both
now use `serde-saphyr` and `serde_yaml_ng` is gone. A test covers numeric keys (`200:`) and very deep documents.

## `bosun run` and the no-system-change docs (WP-89, WP-90, 2026-12-03)

Owner brief (2026-12-03): route an app or API's traffic through Bosun "dynamically and without major system
configurations and changes".

- **What it does.** `bosun run [--proxy ADDR] [--no-proxy LIST] -- <command>` starts the command with the proxy and the
  CA made visible to that process only: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` (both cases), the CA
  bundle variables of the common runtimes (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`,
  `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `PIP_CERT`, `npm_config_cafile`,
  `DENO_CERT`) and the JVM's proxy properties. It uses the proxy already listening, else starts a record-only engine for
  the run. It prints what it set and exits with the command's exit code. Localhost is proxied (an inherited
  `NO_PROXY` is replaced). The system trust store and system proxy are not touched.
- **Not covered.** Programs that ignore these variables, pinned certificates, and the JVM's trust store (it needs a
  Java key store; the docs give the `keytool` step).
- **Tests.** The environment the child sees and its exit code, an inherited `NO_PROXY` not bypassing Bosun, a request
  from the child reaching the proxy rather than the target, a record-only engine started and stopped around the run, a
  command that cannot start, a proxy nobody listens on. `platforms.yml` runs a real HTTPS request through `bosun run`
  on macOS, Windows and Linux and compares the system proxy and trust settings before and after.
- **WP-90.** The proxy page now opens with the ways in, from the least invasive (the bare binary, Open browser,
  `bosun run`, a reverse listener, your own browser) to local capture, each naming what it changes on the machine;
  `capture print` is described as the last resort and trusting the CA system-wide as opt-in. The install, first-session
  and README pages point at `bosun run`. The README line saying Open browser is unverified on Windows and macOS stays
  until the owner's Windows test and the platform checks cover it.

## Portable mode (WP-88, 2026-12-03)

Owner brief (2026-12-03): Bosun should be usable as a bare binary, nothing installed and no administrator rights.

- **What it does.** `--portable`, or an empty `bosun.portable` file beside the executable, keeps all state in a
  `bosun-data` folder beside the executable: configuration, projects, the CA, the downloaded browser and its profile,
  the data key and the logins from `bosun login` (`<data>/client`, no OS keychain). Which folder wins: `--data-dir` or
  `data_dir`, then `--portable`, then `BOSUN_DATA_DIR`, then the marker file, then the platform directory.
- **Visible.** The `serve` start-up shows a `portable` line, and `bosun doctor` says which mode is active and where
  state lives. A read-only program folder gives an error that names `--data-dir`. `data_key_store = keychain` is
  refused in portable mode.
- **Tests.** `crates/bosun/src/portable.rs` (the precedence, as a pure function) and `crates/bosun/tests/portable.rs`:
  the engine run from a copy of the binary in a temporary folder, with the marker, finds the CA, projects and key in
  the folder and an empty fake profile; the flag does the same; `--data-dir` wins and creates no `bosun-data`; `doctor`
  names the mode; a read-only folder fails clearly.
- **Left.** The browser download itself is not run in these tests (it needs the network); it goes to
  `<data>/browser`, so it follows the data directory. WP-89 and WP-90 build on this.

## Encrypted projects: sealed fields, decrypt and an unlock e2e (WP-29 leftovers, 2026-12-03)

Owner decisions (2026-12-02): passphrase-only key wrapping, and no body search inside encrypted projects. Batch 9
(PR #63) sealed bodies, header blocks and WebSocket payloads; this closes the rest.

- **Sealed fields.** An encrypted project now also seals, one value at a time as a `BPE1` record bound to
  `field:<table.column>:<row>`: `flows` query string (new column `flows.path_q`; `path` holds the path only),
  `note` and `error`; `issues` path, detail and evidence; `intruder_attacks` request and config; `intruder_results`
  payloads, matches and extracts; `organizer.note`; `scan_runs.findings`; `oast_callbacks` remote and summary;
  `map_rules.spec`; and the settings `repeater_tabs`, `saved_filters` and `proto_schema`. Host, port, scheme, method,
  path, status, sizes, times, mime, tags and scope stay in the clear for indexes, filters and the site map (recorded as
  known leaks in `docs/threat-model.md`). Code: `crates/bosun-store/src/project/seal.rs` (the cell type and the
  rules), `FIELDS` and `reseal_fields` in `project/encrypt.rs`, and each reader and writer.
- **Rules.** In an unlocked encrypted project a plain non-empty value where a sealed one belongs is refused as
  untrusted; in a plain project a sealed value is refused. A sealed value copied to another row fails to open.
  Issues are bound to their fingerprint; flow deletion still clears evidence to a plain `[]`, read as empty.
- **Settings checked.** `scope`, `match_replace`, `intercept` and `intercept_response_filter` are read when the
  project is opened (before an unlock is possible), so they stay plain, as do tracker, notification, OAST and advisory
  settings. Map rules were also read at start-up and on a project switch; the loader now treats a locked project as
  having none, and unlock (and decrypt) loads them.
- **Migration 19.** `flows.path_q` and `encryption.sealed_fields`. A project encrypted by batch 9 has the mark at 0
  and has its fields sealed (and the file compacted) the first time it is unlocked, rotated or decrypted.
- **Decrypt.** `Project::disable_encryption`, `POST /encryption/decrypt` (admin, passphrase, works on a locked
  project, audited as `project.decrypt` and `project.decrypt_failed`), `bosun_client::Client::decrypt_project`,
  `bosun project decrypt NAME` (passphrase on stdin; offline, refused with exit 3 while a running Bosun has the
  project) and a "Turn encryption off" button in Settings. It re-seals everything to plain text in one transaction,
  rebuilds the search index, deletes the wrapped key and compacts the file.
- **Behaviour in an encrypted project.** `note:` and the issues text filter on detail or path match nothing, `path:`
  matches the path without its query string, and Intruder payload filters match nothing (the SQL guards against a
  blob so it does not error). A locked project returns a locked error from every reader of a sealed field.
- **Tests.** Store: fields seal and read back, no plaintext on disk, locked reads, swapped and planted values,
  plain-project refusal, rotation, decrypt (locked, wrong passphrase, search back, no `BPE1` left, re-encrypt) and the
  upgrade on unlock. API: sealed fields through the API and decrypt (`crates/bosun-api/tests/encryption.rs`). CLI:
  `decrypt_turns_encryption_off_with_the_passphrase_from_stdin`. UI: a Playwright test for turn on, lock, wrong
  passphrase, unlock and turn off.
- **Left.** Nothing in the brief. Not sealed on purpose: see the threat model. An OAST callback arriving while the
  project is locked cannot be stored.

## SQL injection fingerprint: stage 0, hints and a request budget (WP-83 follow-up, 2026-12-02)

- **Promise unchanged.** Still opt-in, per-target `host:port` confirmation, proof only: it reads at most the version,
  the database and the user, and sends no `;`, `UNION`, comment, write, file or command. Every new payload goes
  through `fingerprint::safe` and `Shared::send` (so the scope gate).
- **`safe()` gap closed.** It folded only tab, newline and carriage return, so the ` from `, `into ` and `copy `
  checks (which needed a literal space) were evaded by `\x0b`, `\x0c`, `\x85`, no-break and other Unicode spaces. It now
  folds every whitespace and control character to one space, lowercases with Unicode rules, and finds `from`, `into`
  and `copy` as words (so `from(` is caught too). Regression: `other_whitespace_does_not_hide_a_forbidden_word`
  (`1 and (select 1 from\x0bsecret)` is refused; it was accepted before).
- **Stage 0**, before the techniques, no waiting and no errors needed: a lone quote against a balanced pair (and a
  second pair, which a page that echoes its input fails), an arithmetic differential for numeric values (`v`, `v-0`,
  `v+7-7`, and a control `v+7` that must differ), and a concatenation differential for string values (`||` names
  PostgreSQL, Oracle or SQLite, `+` SQL Server, an adjacent literal MySQL; exactly one must return the normal page).
  Pages are compared with nonces, timestamps and CSRF-like tokens blanked (the boolean technique uses the same
  comparison now) and each positive comparison is repeated. Stage 0 never reports by itself: it orders what follows (string or
  number context first, the likely DBMS first), and the finding still comes from the error, boolean or time technique
  with the three reads as before. The finding says what stage 0 saw.
- **Candidate order.** The `Server` and `X-Powered-By` headers, session cookie names and database error text on the
  lone-quote page, plus stage 0, order the DBMSs for the error, boolean and sleep probes. When stage 0 or an error text
  names the family, the other DBMSs' error and sleep probes are not sent. The WP-82 technology fingerprint is in a crate
  `bosun-active` does not depend on, so it is not used.
- **Budget.** `fingerprint::POINT_BUDGET` = 40, `Options::fingerprint_budget`, per insertion point and counting every
  request. When it runs out before the injection is proven the check stops and records an `info`, `tentative` finding
  ("inconclusive"). Once the injection is proven the reads are not cut off: a blind read needs several requests per
  character, so it stays bounded by `MAX_VERSION` and `MAX_NAME` instead. A filter no longer costs a full second run
  per respelling: one always-true probe per spelling picks the one that gets through.
- **Tests.** Testbed `/sqli/diff/*` (numbers) and `/sqli/diffstr/*` (strings), pages with a nonce, timestamp and token and
  no errors needed, and `-hdr` variants with a stack's headers and cookie, each with `-safe` twins. Every supported DBMS is
  proven within the default budget (all routes, with the budget enforced); a target that answers everything alike
  stops at exactly the budget; a proof that needs more than the budget is inconclusive.
- **Requests, total including reads (before, after).** Error-based 3-5 to 12-13; boolean 288-335 to 291-338 (SQLite
  60 to 63), time-based 16-17 to 19-20; a non-injectable target 18-20 to 18-21. Stage 0 costs 3 to 9 requests. It pays
  back only where a hint exists: a stack's headers save one to two probes (`-hdr` tests assert it), and the
  concatenation or error text drops the other DBMSs' sleep probes.
- Left: a run of stage 0 against real applications (pages that vary beyond the blanked tokens make a comparison
  unstable and so give no hint); the WP-82 technology fingerprint as a hint once the crates can share it.

## Proxy modes, first slice: reverse listener and TLS key log (WP-78, 2026-12-02)

- **Decided (owner):** per-OS local capture comes before WireGuard. This slice is the two parts that need neither.
- **Done:** reverse-proxy mode (`[proxy.reverse]`, `bosun serve --reverse-upstream URL [--reverse-keep-host]`, a
  `reverse` field on `/proxy/listeners`): the listener sends every request to one upstream with `Host` rewritten,
  refuses CONNECT, accepts plain HTTP and TLS (a certificate from the Bosun CA for the requested name), and checks
  every request with the scope gate (out of scope and the stop switch give 403, recorded, nothing sent). TLS key log
  (`proxy.tls_key_log_file`, `--tls-key-log FILE`): `SSLKEYLOGFILE` lines for both TLS legs, off by default, restart
  only, mode 0600, with warnings in the config, CLI, docs and at start-up. Tests: `crates/bosun-proxy/tests/reverse.rs`
  (a captured TLS 1.3 session is decrypted from the log with rustls's own AEAD and key schedule; the ClientHello's
  `client_random` selects the session), config and key log unit tests, and `serve --reverse-upstream --tls-key-log`
  in `crates/bosun/tests/admin_cmds.rs`. Threat model section added.
- **Left in WP-78:** per-OS local capture, WireGuard (later), guided phone and emulator setup, a UI form for adding a
  reverse listener (the Settings table shows and preserves one), key logging for the Repeater and scanner engine, and
  an upstream path prefix.

## Browser row, updates and layout check (WP-21), and docs pages (WP-70) (2026-12-03)

- `GET /api/v1/browser` (tester) returns the source (`configured`, `bundled`, `downloaded`, `system`, `per_user`,
  `packaged`, `path`), the path, the version of a downloaded browser, the pinned Chrome for Testing version and
  whether it is newer. Only a downloaded browser is ever reported as outdated. `POST /api/v1/browser/install`
  (admin, audited) starts the pinned download in the background; the settings page has a Browser row with Download
  and Update buttons and shows progress and the last error. The bosun-api crate gets the installer through a trait
  (`BrowserInstaller`), implemented by `bosun::provision::Installer`.
- After unpacking, `provision::check_layout` checks the executable's path per platform (and the execute bit on Unix)
  before the old browser is replaced. Tests use synthetic archives for linux64, mac-arm64, mac-x64 and win64, and
  check that the launcher's search finds what the layout check demands. Not run: a real download on macOS or
  Windows, and the Download button end to end.
- Docs: `docs/site/writing-checks.md` (with `crates/bosun-checks/tests/docs_examples.rs` keeping its examples and
  quoted errors true), `docs/site/reverse-proxy.md`, and `docs/site/plugins.md` (a design stub, marked as not
  available). `scripts/build-docs.py` NAV has them.

## WP-78 part: per-OS local capture plans (2026-12-03)

- **Decided by the owner:** per-OS local capture first, no WireGuard. Built on the transparent proxying of WP-31.
- `bosun_proxy::capture` only generates text and never runs anything: Linux nftables in its own table
  (`inet bosun_capture`, one-command teardown, `skuid` exemption for Bosun's own user so traffic does not loop), macOS
  pf (`rdr` on `lo0` plus `route-to lo0` in an anchor, user exemption), and Windows as an explicit proxy only
  (`netsh winhttp` and the per-user Internet Settings; transparent capture would need a WFP driver, not planned).
- Strict validation, since the output is shell text: loopback listener with a port, 1 to 16 ports, exempt user
  `^[_a-z][a-z0-9_-]{0,31}$`. Regression tests with hostile input such as `bosun; rm -rf /`.
- Offline CLI `bosun capture print --os ... --listener ... --run-as USER [--ports 80,443]` and
  `GET /proxy/capture-plan` (viewer; notes when no invisible listener is configured), with a client method,
  OpenAPI entry and regenerated `api-types.ts`. Threat model: "Local capture plans".
- Not tested: the generated rules against a live nftables or pf (needs root; `pfctl` and macOS were not available).
  On macOS the listener cannot yet read the original destination (no `SO_ORIGINAL_DST`; pf's `DIOCNATLOOK` is not
  implemented), so it relies on SNI or Host.
- Left in WP-78: reverse-proxy mode, the TLS key log, phone and emulator guidance, a UI form for listeners.

## Desktop: shell on the child-process model, and packaging (WP-19 and WP-22, 2026-12-03)

**WP-19: Tauri shell on the child-process model.**

- **Why:** macOS and Linux keep Tauri, but it should behave like the Windows app. `crates/bosun-desktop` ran the
  engine in-process.
- **Do:** spawn `bosun serve --embedded` and sign in with the ticket; keep the no-IPC rule and the navigation filter;
  allow one running instance (focus the existing window); update `docs/architecture.md`.
- **Done when:** the desktop CI job builds on Linux and macOS, and a smoke test launches the app headless where possible.
- **Done (2026-12-03, `wp-19-22-desktop`):** `bosun-desktop` no longer links the engine. It finds `bosun`
  (`BOSUN_BIN`, else next to itself, else `PATH`), runs it with `--data-dir <dir> serve --embedded` and
  `BOSUN_KEYCHAIN_DEFAULT=1` (new: `Config::load` reads it; the shell used to set the field after loading), reads the
  handshake and keeps the stdin pipe, so the engine ends with the shell however the shell ends. It signs in by
  evaluating one synchronous `POST /api/v1/auth/ticket` on the engine's own `/healthz` page (no script there) inside the
  webview, so the session cookie lands in the webview's jar from the engine's `Set-Cookie`, HttpOnly. The first plan,
  `WebviewWindow::set_cookie`, hung on Linux when a D-Bus session existed (wry waits in `gtk::main_iteration` for a
  callback) and cost 30 s without one, so it was dropped. The window stays hidden until the UI has loaded. If the
  engine exits, the shell quits and leaves the reason in `<data>/desktop-error.txt`. One instance per data
  directory: an advisory lock on `desktop.lock` plus a loopback focus socket (`desktop.port`); no dependency.
  Tests: `cargo test -p bosun-desktop` (handshake parsing; the real binary starts and ends when its stdin closes;
  a missing binary explains itself; two instances and a stray byte on the focus socket) and a headless smoke run
  (`BOSUN_DESKTOP_SMOKE=1`: after the UI loads, `/auth/me` asked from inside the webview must answer 200), both in the
  CI desktop job under `xvfb-run`. Run locally on Linux with and without a D-Bus session; a second launch exits 0 at
  once and killing the shell leaves no engine behind. No IPC, same navigation filter. `docs/architecture.md` and the
  threat model say how it works.
- **Not done / not run:** the macOS and Windows shells (macOS CI is paused; the release workflow builds them but runs
  no smoke test); `set_cookie`-free sign-in is only run with WebKitGTK; a session lasts 12 hours (`session_hours`)
  and the ticket is single-use, so an app left open longer shows the sign-in page until it is restarted.
- **Dependencies:** none added. `bosun` and `tokio` left the shell's `Cargo.toml`; it takes `serde_json` and `tracing`
  (both already in `Cargo.lock`) to read the handshake and log.

**WP-22: Desktop packaging and updates (part).** Open items stay in `roadmap.md`.

- Linux AppImage, deb and rpm, macOS dmg and a Windows NSIS setup are built by the `desktop` job in `release.yml` from
  `tauri.conf.json` plus the merge config `tauri.bundle.conf.json` (adds the sidecar), named
  `bosun-desktop-<version>-<target>.<ext>`, checksummed and cosign-signed with the rest. `mainBinaryName` is
  `bosun-desktop` so the deb's `/usr/bin/bosun` is the engine (the CLI) and not clashing with the app. Unsigned by the OS
  schemes; the macOS bundle is ad-hoc signed so Apple silicon starts it. The deb is installed and started headless in the
  job. **Not yet run:** the job needs `cargo install tauri-cli` (pinned) and has not executed anywhere.
- winget: `packaging/winget` (three template files, `@VERSION@`, `@URL@`, `@SHA256@`) and `scripts/winget-manifest.sh
  <version> <setup.exe> <out-dir>` fill them. To publish: after a release, download its `-setup.exe`, run the script,
  `winget validate <out-dir>`, copy the three files to `manifests/m/MacLeodTech/Bosun/<version>/` in a fork of
  `microsoft/winget-pkgs` and open a pull request. Not submitted.
- Design for signed auto-update, off by default under a managed-environment policy: `docs/desktop-updates.md`. Not built.

## Lookout: ACME certificates (WP-58, 2026-12-02)

- `[acme]` in Lookout's config (`directory`, `state_dir`, `terms_agreed`, optional `contact`, `ca_pem`,
  `renew_before_secs`, `retry_base_secs`) replaces `tls_cert` and `tls_key`. Lookout orders the wildcard
  `*.<domain>` with DNS-01, publishing the value itself at `_acme-challenge.<domain>` from its own DNS server,
  installs the certificate in the HTTPS listener (which resolves it per handshake, so renewals need no restart), and
  renews 30 days before expiry with back-off after failures. State directory (`0700`; `0600` files, atomic writes):
  `account.key`, `cert.key`, `cert.pem`, `audit.log`. Account and certificate changes are audited; keys never reach a
  log or an audit entry. A mock CA, `bosun_testbed::start_acme`, and nine tests in
  `crates/bosun-testbed/tests/acme_lookout.rs`; unit tests for the JWS, the URL rules, the audit log, certificate
  checks and config validation. The container recipe, compose file, Quadlet unit and `docs/containers.md` have the
  state volume. Threat model: "TLS from ACME" in the Lookout section.
- **Decision: an in-house client, not a crate.** The usual choices (`instant-acme`, `rustls-acme`, `acme-lib`)
  are permissively licensed and maintained, but none is a clear win here. None is in `Cargo.lock`, so each would bring
  its own HTTP stack and crypto-backend choices into a binary that deliberately has few dependencies; `rustls-acme`
  is built around TLS-ALPN-01 and HTTP-01, which cannot validate the wildcard Lookout needs (callback names are
  `<token>.<domain>`); and the others leave DNS-01 publication, persistence, renewal and the audit trail to us
  anyway. What Lookout needs from RFC 8555 is small: one account, one order for one wildcard name, one challenge
  type, one signing algorithm (ES256). The client is a few hundred lines over crates that are already in
  `Cargo.lock` and in the workspace (`ring` for ES256, `rcgen` for the keys and CSR, `hyper` and `tokio-rustls` for
  the transport, `webpki-roots`, `x509-parser`, `base64`), so `Cargo.lock` gains no package and the `cargo deny`
  result is unchanged. The cost is that we maintain the protocol code; the strict mock CA and its tests keep it
  honest. (I did not install or build the candidate crates to measure them: the choice rests on the points above.
  Revisit it if more challenge types or CAs with quirks are needed.)
- Left: a run against a real CA (staging) on a real delegated zone; a certificate that also covers the apex.

## Optional `legacy-tls` backend (WP-46, 2026-12-02)

- **Brief.** An opt-in Cargo feature (OpenSSL) for very old targets (SSLv3, TLS 1.0, weak ciphers), upstream only,
  used by WP-40 when a per-target setting asks for it; a `cargo-deny` exception scoped to the feature; not in default
  builds or the published images. Done when a feature-gated test reaches a TLS 1.0 test server and default builds
  still contain no OpenSSL.
- **Dependency choice (approved by the owner).** The `openssl` crate (MIT or Apache-2.0; `openssl-sys` MIT, plus
  `openssl-macros`, `openssl-probe`, `foreign-types`, all permitted by `deny.toml`), **linked from the system**
  (`libssl-dev`), not `vendored`: vendoring builds OpenSSL with `no-ssl3` and without the weak suites, needs perl and a
  C toolchain, and would put a private OpenSSL copy to patch in every build, while the system library is patched by
  the distribution. The price is that what can be reached depends on the system OpenSSL (see the limits below). No
  `tokio-openssl`: the async wrapper is about 150 lines of safe code over memory buffers (`bosun-http/src/legacy.rs`).
- **Feature chain.** `bosun-http/legacy-tls` (the OpenSSL code), `bosun-api/legacy-tls` and `bosun/legacy-tls` forward
  to it; `bosun-testbed/legacy-tls` builds the test servers. All are off by default.
- **How it is used.** `SendOptions::legacy_tls` asks for it on one send, and `proxy.legacy_tls_hosts` (restart-only,
  a config-file list of hosts, like `upstream_sni`) turns it on for chosen hosts in the Repeater, Intruder, Sequencer
  and scanner (`Connector::with_legacy_tls_hosts`). HTTP/1.1 only (ALPN is not offered; an HTTP/2 send to such a host is
  an error). The OpenSSL context has no protocol floor, cipher string `ALL:COMPLEMENTOFALL:@SECLEVEL=0`, unsafe legacy
  renegotiation allowed, and verifies the certificate only when `verify_tls` is on. The negotiated protocol and cipher
  are kept in `TlsInfo` like any other send (for example `TLSv1`, `AES128-SHA`). Pooled connections are keyed by the
  stack too. Without the feature the same options fail with a TLS error that names the feature. The proxy's own
  upstream client (browser traffic) is not affected.
- **Limits.** What the library will speak decides the reach: Debian and Ubuntu builds of OpenSSL 3 leave out SSLv3,
  RC4, DES and 3DES (`no-ssl3`, no `enable-weak-ssl-ciphers`), so those need an OpenSSL built with them. TLS 1.0 and
  1.1, CBC suites with SHA-1, anonymous suites and the NULL suites work at security level 0.
- **Testbed.** `bosun_testbed::start_legacy_tls(LegacyKind::{Tls10, Tls11, NullCipher, Modern})` completes real
  handshakes through the system OpenSSL; `Modern` (TLS 1.2 and 1.3, strong suites only) is the safe twin.
- **Tests.** `crates/bosun-http/tests/legacy_tls.rs`: rustls fails against TLS 1.0 while the legacy stack reaches it
  (version, cipher, certificate and timings recorded); TLS 1.1; the NULL cipher; the twin works with both stacks; a
  per-host setting turns it on for that host only; the gate refuses an out-of-scope target before any connection;
  pooled connections do not cross stacks; certificate checking when asked; a 40 kB request crosses the adapter; a
  build without the feature says how to get it. `proxy.rs` tests the config list and its validation.
- **CI.** The `legacy-tls` job installs `libssl-dev` and runs clippy and the tests with the feature. The `deny` job runs
  `cargo deny --all-features` as well, `deny.toml` allows `openssl-sys` only as a dependency of `openssl`, and a step
  fails if `cargo tree -i openssl-sys` finds anything in the default build.

### Vendored `legacy-tls-vendored` (WP-46, second part, 2026-12-02)

- **What it is.** `legacy-tls-vendored` (`bosun-http`, forwarded by `bosun-api` and `bosun`; `bosun-testbed` has the
  same name) implies `legacy-tls` and links a private OpenSSL 3.6 built from source by `openssl-sys` (`openssl/vendored`),
  so SSLv3, RC4 and 3DES can be reached, which the Debian and Ubuntu system build lacks. Needs `perl` and a C
  toolchain; not `libssl-dev`. The default build and the system-linked `legacy-tls` are unchanged
  (`cargo tree -p bosun -i openssl-sys` still finds nothing by default).
- **How the build options are set.** `openssl-src` 300.6.1 has no way to pass Configure flags from outside; it has Cargo
  features, and its `ssl3` (`enable-ssl3 enable-ssl3-method`), `weak-crypto` (`enable-weak-ssl-ciphers`, `enable-md2`,
  `enable-rc5`) and `legacy` (builds the legacy provider) are what is needed. `openssl-sys` uses `openssl-src` as a
  *build* dependency, and with resolver 2 a normal dependency does not share features with it, so `bosun-http` and
  `bosun-testbed` list `openssl-src` under `[build-dependencies]` (optional, behind the feature, with those three
  features) although no build script uses it. `Cargo.lock` gains only two edges, no package: `openssl-src` was
  already locked as an optional dependency of `openssl-sys`. `deny.toml` bans `openssl-src` except as a dependency of
  `openssl-sys`, `bosun-http` and `bosun-testbed`; its licence (MIT or Apache-2.0) was already allowed.
- **Two things OpenSSL 3 needed beyond the flags.** RC4 is in the legacy provider, not the default one (`RC4-SHA`
  gave "no cipher match"): the legacy provider is built in statically (it is, with `no-module`), and both `default`
  and `legacy` are loaded once per process (loading a provider by name turns the implicit default off). SSLv3 is off
  unless asked for: the client sets the minimum protocol to SSLv3 and clears `SSL_OP_NO_SSLV3`, as does the test
  server. 3DES (`DES-CBC3-SHA`) worked with `weak-crypto` at `SECLEVEL=0` in the default provider.
- **Testbed.** `LegacyKind::{Ssl3, Rc4, Des3}` (each only with `legacy-tls-vendored`): SSLv3 with `AES128-SHA`,
  TLS 1.0 with `RC4-SHA`, TLS 1.0 with `DES-CBC3-SHA`. `Modern` is the safe twin for all of them.
- **Tests** (`crates/bosun-http/tests/legacy_tls.rs`, module `vendored`): each of the three is refused by rustls and
  reached by the legacy stack with the version and cipher recorded (`SSLv3`/`AES128-SHA`, `TLSv1`/`RC4-SHA`,
  `TLSv1`/`DES-CBC3-SHA`); the twin gives a legacy client TLS 1.3 and no weak suite. All 13 tests of the file pass
  with the feature.
- **CI.** A separate job `legacy-tls-vendored` installs perl and build-essential, runs clippy and the tests with
  the feature (the OpenSSL compile makes it slow, so it is a job of its own); the `deny --all-features` step covers
  the graph.
- **Repeater.** `SendBody` gained `legacy_tls` (default false; refused with HTTP/2) and the Repeater has a "Legacy TLS"
  checkbox for HTTP tabs, which sets `SendOptions::legacy_tls`. `docs/openapi.json` and `web/src/lib/api-types.ts`
  were regenerated.
- **Maintenance cost.** The OpenSSL in the binary is a private copy: a fix reaches it with `cargo update -p openssl-src`
  and a rebuild, not through the operating system. Do not use this feature in a build you hand to others without a
  plan for that.

## Advanced checks, client-side desync (WP-63, 2026-12-02)

- `active-client-side-desync` (CWE-444; opt in, so only when named, and only on a server with a browser): for each
  origin in the scan (one URL per origin), the browser opens a blank page (never a page of the target's) and makes
  four requests in turn: the URL, a path that does not exist (`/bosun-csd-<canary>`), a `no-cors` `POST` to the URL
  whose body is `GET /bosun-csd-<canary> HTTP/1.1` and one header left open, and the URL again. If the server answered
  the `POST` without reading its body, the body and the next request make one request, and the last answer is the
  missing path's (`404` where the URL gave `200`). The finding is certain (high) when the last answer has the status of
  the missing path, not the URL's, on the same connection the `POST` used and a reused one (from the DevTools
  `Network` events: `connectionId` and `connectionReused`, now kept on every observed exchange together with a
  start order). No script reads a response.
- Every request goes through the gate as source `scanner`. Five requests per origin. A page that cannot be probed
  (refused by the gate, a timeout) gives no finding. The pool for this check starts the browser with Chromium's Local
  Network Access check off (`LaunchConfig::local_network`), because a blank page is "public" to it and would not be
  allowed to reach an internal target at all.
- Testbed: `start_desync(vulnerable)` is a keep-alive server that answers a `POST` without reading its body, and its
  twin that does. A real-Chromium test finds the first and not the second (skipped where no browser can start).

## Advanced checks, DOM XSS through the browser (WP-63, 2026-12-02)

- `active-dom-xss` (CWE-79; opt in, so only when named, and only on a server with a browser): each GET target is
  loaded in the crawler's browser (clean environment, own profile, sandbox, only the gate's approved addresses
  resolvable) with a fresh canary in one source at a time: each query parameter, the fragment, and `window.name`. A
  script injected with `Page.addScriptToEvaluateOnNewDocument` (the page's CSP does not apply to it) wraps the sinks
  (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write(ln)`, `eval`, `Function`, string `setTimeout` and
  `setInterval`, `script.src` and `.text`, `iframe.src` and `.srcdoc`, `a.href`, `window.open`) and records the ones
  handed the canary. That is a tentative finding (medium). It is certain (high) when a payload for that sink kind
  makes the page set `window.__bosun_ran` to the canary; never an `alert`.
- Every request the browser makes goes through the gate as source `scanner`. Probes are capped at 40 page loads per
  URL, 12 query parameters and 50 URLs per scan; stopping the scan stops the phase. The findings are ordinary scan
  findings (Scans panel, diffs, issues). Naming the check on a server with no browser is a 409 at start.
- `location = ...` cannot be wrapped (the property is unforgeable), so assignments to it are not seen. While the
  script is injected `eval` is indirect. The finding has no flow (`flow_id` 0): the browser's own load is not stored
  as a scan flow, and its loads do not count against `max_requests`.
- Testbed: `/dom/hash` (fragment to `innerHTML`), `/dom/query?q=` (to `document.write`), `/dom/name` (`window.name`
  to `eval`) and the safe twins `/dom/*-safe` (`textContent`). Tests: unit tests over the scripted CDP transport and a
  mock engine, a real Chromium test in `crates/bosun-browser/tests/real_browser.rs`, the API refusal in
  `crates/bosun-api/tests/scan.rs`. The trace parser is in the `cdp_messages` fuzz target.

## Advanced checks, second part: cache deception and request smuggling (WP-63, 2026-12-01)

- `active-cache-deception` (CWE-524, high, certain): for a GET page the scan is signed in to (cookies, a credential
  header, or a login macro). It compares the page as the scan sees it with the page as a stranger sees it (the same
  means the page is public and the check stops), then asks for `<path>/<marker>.css` signed in (must be the same
  page) and again as a stranger; the signed-in page coming back to the stranger means a cache stored it. The path is
  made up by the probe, so no real visitor is served the page.
- `active-request-smuggling` (CWE-444, high, firm; opt in, like prototype pollution): timing only, nothing is
  smuggled. A `POST` whose `Content-Length` and `Transfer-Encoding: chunked` disagree (CL.TE; TE.CL as well at high
  strength, as it can take a byte of someone else's request) must hang for the whole 4 second window twice, with an
  ordinary request answered at once before and after. Once per `host:port`.
- Testbed: `/account` and `/account-safe` (a `.css` path is cached whatever the cookie; the twin sends
  `Cache-Control: private`), and `Framing::{ClTe, TeCl, Strict}` servers that read a body the way a pair of servers
  that disagree would. Tests in `bosun-active/tests/core_checks.rs`.
- Two flaky tests fixed: the rebinding test in `oast.rs` scanned the planted page and its twin at concurrency 4, and
  the check measures a host once, so the twin could use up the measurement (the scan now runs one at a time); the
  `discover.rs` test waited a fixed 300 ms for the history and now polls.
- `active-oauth-redirect-uri` (CWE-601, high, certain): a GET with a `redirect_uri` parameter is sent again with a
  made-up host and (medium strength and up) the registered host followed by a name of ours; a redirect to that host
  means the endpoint does not compare the value with the registered one, or compares only its start.
- `active-oidc-config` (CWE-757): reads `/.well-known/openid-configuration` once per host and reports `none` among the
  ID token algorithms (high), the implicit flow, and PKCE offered without S256 (low). Only a document that names an
  issuer counts. The parser of the document is unit tested with a strong and a weak provider.
- Testbed: `/oauth/authorize` (any value), `/oauth-prefix/authorize` (start only), `/oauth-safe/authorize` (exact) and
  `start_with_oidc` (the weak provider document; off otherwise so default scans stay exact).
- `active-race-condition` (CWE-362, high, firm; destructive, so only when named): a POST, PUT, PATCH or DELETE is
  sent 12 times at once (6 at low strength) on separate connections. It is reported when at least two succeed and the
  same request sent afterwards is refused with a 4xx (not 429 or 408): a single-use action that is not atomic. A
  request that simply repeats (every copy and the later one succeed) is never reported. Testbed: `/redeem` (a window
  between check and claim) and `/redeem-safe` (atomic).
- The same check sends its copies in one write on one HTTP/2 connection (`Engine::send_h2_batch`, WP-41) when the
  target is https and negotiates h2, which narrows the window to what the network allows; otherwise on separate
  connections. The finding says which. The burst counts as that many requests against the cap and goes through the
  gate; any failure to use h2 falls back to the separate connections.
- Testbed: `start_secure()` is the whole testbed over TLS (self-signed, `127.0.0.1`) that speaks h2 to a client that
  asks for it and HTTP/1.1 otherwise. Its h2 side is a small hand-written server (settings and ping acknowledged,
  each stream answered as its own task, so one slow answer does not hold up the rest) that reads only the literal
  header encoding the scanner's client writes. Tests in `bosun-active/tests/secure_testbed.rs`.
- `active-request-smuggling` now also covers HTTP/2 downgrade on an https target that negotiates h2 (same two-hang
  timing rule, ordinary h2 requests before and after): H2.TE (a `transfer-encoding: chunked` header with a chunked body
  that never ends) at medium strength and up, H2.CL (a `content-length` longer than the body) at high strength only,
  as the back end is left waiting for bytes it takes from the next request. The scan engine sends these with
  `Shared::send_h2_framed`, which writes the h2 request exactly as built. Testbed: `start_secure_with(Downgrade::{None,
  Te, Cl})`, an HTTP/2 side that behaves like a front end passing that header to a back end that reads it.
- WP-63 is complete.

## SQL injection fingerprint, proof only (WP-83, 2026-12-02)

- Owner's decision: exploitation stops at proof. `active-sqli-fingerprint` confirms a SQL injection and names the
  DBMS, its version, the current database and the current user, and nothing more: no table, row, credential or file
  is read, and no stacked, `UNION`, comment, write or file statement is sent. Payloads come from a fixed list, and each
  is checked against a deny list before it is sent (a failing payload ends the check for that insertion point).
- Techniques: error-based (MySQL, PostgreSQL, SQL Server), boolean blind (those and SQLite; at most 24 characters of
  the version and 32 of each name, read by comparison) and time based (MySQL, PostgreSQL; names the DBMS only).
- Intrusive and opt-in: it runs only when named, needs each target confirmed (`host:port`, `confirm_fingerprint` in the
  scan request, `Options::fingerprint_confirmed` in the engine; an unconfirmed target is not contacted and is listed in
  the report's `unconfirmed`), cannot be scheduled, and its start is audited with the confirmed targets. Every
  request goes through `Gate::check`, with a pause of its own before each probe on top of the scan's delay.
  `/scan/checks` gains `opt_in` and `intrusive`; the Scans panel warns and asks for the confirmation.
- Testbed: `/sqli/error/{mysql,pg,mssql}`, `/sqli/blind/{mysql,pg,mssql,sqlite,oracle}`, `/sqli/time/{mysql,pg}` and a
  `-safe` twin of each (no tables behind them). Tests: `bosun-active/tests/sqli_fingerprint.rs`, unit tests in
  `fingerprint.rs`, `bosun-api/tests/scan.rs`.
- Oracle (boolean blind only: there is no error-based form without a package this check does not call). It has no
  version function, so the version comes from one read of the banner, `SELECT BANNER FROM V$VERSION WHERE ROWNUM=1`;
  that is the single `FROM` besides the PostgreSQL sleep that the deny list allows. The name is
  `SYS_CONTEXT('USERENV','DB_NAME')` and the user is `USER`.
- Tamper transforms (spelling only, never meaning): when an always-true condition gets a different status or page from
  the unchanged value (and the page does not just repeat it), the check retries with mixed-case keywords, a tab for
  every space, and a doubled `AND` (for a filter that strips it once), in that order. Text inside quotes and numbers
  such as `0x7e` are not changed. The deny list reads the plain meaning (case folded, tabs and newlines as spaces), so
  a respelled payload is held to the same limits. The finding says the probes were respelled and how. A page that
  shrugs the condition off is never respelled. Testbed: `-waf-case`, `-waf-space` and `-waf-strip` after any
  `/sqli/blind/<db>` name.
- SQL Server time technique (names the DBMS only): `WAITFOR DELAY '0:0:2'` against `'0:0:0'` after the original
  value (no `;`; in a quoted value the query's own closing quote ends the literal). `safe` allows that one fixed form
  only (once, at most 2 seconds, nothing after it). Respelled with the tamper transforms like the other probes.
  Testbed: `/sqli/time/mssql` (and `-safe`, `-waf-*`). E2E: the Scans panel test for the opt-in, the confirmation
  and the finding (`e2e/tests/ui.spec.ts`).

- DBMS hint (2026-12-03): the scan API reads the technology fingerprint (WP-82) of recorded flows for each confirmed
  target and passes `Options::dbms_hints` to the check, which then tries that DBMS first (IIS and ASP.NET: SQL Server;
  PHP and its common applications: MySQL; Django and Rails: PostgreSQL). It reorders the probes only; none is skipped,
  so a wrong hint costs requests, not results. `bosun-active` still does not depend on `bosun-checks`. Testbed:
  SQL Server error-based 5 to 3 requests, PostgreSQL 4 to 3, Oracle blind 322 to 318.
- Trial on real applications (2026-12-03, local containers from `bench/compose.yaml`, removed afterwards): DVWA (security
  low, signed in) and Juice Shop, 17 targets, `bosun-active/tests/trial_real_apps.rs` (ignored by default). The first run
  gave 4 false positives, all on Juice Shop: an error page that quotes the URL (percent-encoded, or with its punctuation
  dropped) was read as a PostgreSQL version. Fixed with regression tests; the rerun gave 0 false positives, found DVWA's
  3 injectable pages and none of Juice Shop's 2 (they need a comment, which the deny list forbids). The check sent 2,103
  requests against 1,515 for all default checks together on the same targets. One run on one machine.
- Left: a stacked-free SQL Server time technique, a UI e2e test.

## Accessibility: axe-core scan (WP-73, 2026-12-02)

- `@axe-core/playwright` 4.14.1 (with `axe-core`, locked in `e2e/package-lock.json`; `npm audit` already runs in the `e2e`
  CI job) scans the UI in the Playwright suite, in both themes, with the tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`,
  `wcag22aa` and `best-practice`: the main view, context menu, Layout menu, command palette, shortcut help, layouts
  dialog and every panel in the header. A run lists every violation with its view; there are no exceptions.
- Real problems it found and the fixes: the tab strip held non-tab buttons (the tablist now holds only tabs; the
  mouse-only close buttons are hidden from it); the History header had rows outside a table; empty column headers got
  hidden text; menu items and Intercept buttons had names that dropped their visible shortcut text; unnamed selects in
  Settings; the audit log's scroll area was not keyboard reachable; no page heading (`Bosun` is the `h1`); heading levels
  skipped in Findings, Target and Projects; targets under 24 px (filter chips, filter box, disclosure headings); the
  context menu outside any landmark (now inside `<main>`); black text on the light accent in Projects (now `--on-accent`).
- Still open in WP-73: a screen-reader pass (needs a person).

## Advanced checks, first part: web cache poisoning (WP-63, 2026-12-01)

- `active-cache-poisoning` (CWE-349, high, certain): a GET page is requested with `X-Forwarded-Host`, `X-Host` or
  `X-Forwarded-Server` set to a fresh name; when the name comes back in the page or `Location`, the same URL is asked
  for again without the header, and the finding is raised only if the name is still there (a cache kept it). Both
  requests carry a cache-busting parameter that only the probe uses, so no real visitor is served the planted value.
- Testbed: `/cached` (cache keyed by URL only) and `/cached-safe` (the header is in the key). Test in
  `bosun-active/tests/core_checks.rs`.
- Left in WP-63: web cache deception, request smuggling (CL.TE, TE.CL, H2 downgrade, client-side desync), DOM XSS
  through the browser, race conditions (single-packet sends) and OAuth/OIDC misconfiguration.

## Scheduled scans and scan diff (WP-84, 2026-12-01)

- Migration 16 adds `scan_schedules` (the scan request sealed with the data key, interval, next and last run) and
  `scan_runs` (the findings of each finished scan, the last 200). A timer in the server starts due schedules through
  the normal scan queue; a schedule never has two scans in flight; a server that was off runs a due schedule once; an
  unusable one is switched off and audited. `POST/GET /scan/schedules`, `PUT/DELETE /scan/schedules/{id}`,
  `POST /scan/schedules/{id}/run`, `GET /scan/runs`, `GET /scan/diff?from&to` and `GET /scan/schedules/{id}/diff`
  (tester to change, audited). `bosun schedule` (add, list, on, off, remove, run, runs, diff; a diff exits 1 on new
  findings) and a Schedules section in the Scans panel with a run comparison.
- Tests: store (due times, no catch-up, reopen the file, run cap), `crates/bosun-api/tests/schedule.rs` (a schedule
  and its timer, new/fixed/unchanged between runs, audit entries, an unusable request), the interval parser, and an
  e2e test of the panel.
- Left: nothing in WP-84 (the notifications and cron times landed in the next entry).

## Notifications and cron schedules (WP-84, 2026-12-02)

- **Cron times.** Migration 17 adds `scan_schedules.cron`. `POST /scan/schedules` takes `every_secs` or `cron` (exactly
  one): five fields in UTC (lists, ranges, steps, month and weekday names, `@hourly`/`@daily`/`@weekly`/`@monthly`),
  runs at least 5 minutes apart, an expression that never matches (31 February) refused. The parser is in
  `bosun_store::cron` (no dependency; fuzz target `cron_expr`, added to the CI matrix). The next run is the next clock
  time after the tick (no catch-up), also when a schedule is switched on again. `bosun schedule add --cron`.
- **Notifications.** `GET/PUT /notifications` (admin, audited as `notifications.update`) and `POST /notifications/test`
  (admin, audited). Up to 10 webhook destinations (`json` or `slack` body, `new_findings` or `every_run`, optional
  vault bearer credential, `allow_private`). When a scan a schedule started ends, each wanting destination gets one
  POST through the raw engine with a gate restricted to the configured hosts; every send and failure is audited
  (`notify.send`, `notify.fail`) with host and name, never the URL path or credential. `bosun schedule notify`
  (list, `--set FILE`, `--test NAME`), client methods `notifications`, `put_notifications`, `notifications_test`, and a
  Notifications section (admin) in the Schedules panel of the Scans page.
- Tests: `bosun_store::cron` unit and property tests, `crates/bosun-api/tests/notify.rs` (admin-only, validation, gate
  refusal of a name that resolves to loopback, bearer from the vault, baseline/new/every-run delivery, a dead
  destination audited, manual scans silent, cron schedules), message rendering unit tests.
- Notes: a webhook URL may not carry a query (put a secret in the path or the vault bearer credential); the first run
  of a schedule counts all findings as new.

## CI: live interactsh, browser seccomp, tracker settings (2026-12-01)

- `interactsh-live` builds interactsh-server v1.4.1 and runs `interactsh_live.rs` against it.
- `seccomp-browser` runs `deploy/seccomp/check-sandbox.sh` (Chromium with its own sandbox on, as a non-root user) under
  Docker with `bosun-browser.json`, under rootless Podman with it, and under Docker with the stock profile, which must
  fail. Locally the first and third were run (it passes with our profile, and Chromium reports "No usable sandbox"
  with the stock one); the Podman step has not run anywhere yet.
- Playwright: Jira refreshes its OAuth token with a JSON request, and Linear takes a personal API key (settings,
  reload, push, the exact calls the tracker saw).

## Browser download (WP-21, 2026-12-01)

- `bosun install-browser` downloads Chrome for Testing 158.0.8127.88 into `<data>/browser` after asking (`--yes`
  skips). Size and SHA-256 are pinned per platform in `bosun::provision` (the vendor's JSON has no hashes; I computed
  them from the four files). The hash is checked as the file streams in, and a mismatch deletes it before anything
  is unpacked. Unpacking uses the `zip` crate (inflate only) with entry and size caps. Tests cover a good archive,
  a wrong hash (old browser kept), a wrong size and a path escape; the Linux download was run for real and the
  unpacked browser reports its version.

## OAuth refresh: JSON token requests (WP-85, 2026-12-01)

- `oauth.token_format` (`form`, the default, or `json`) sets how the refresh request is encoded. Atlassian's token
  endpoint (Jira Cloud) takes a JSON body, GitHub and Linear a form. The settings form has a selector; the test
  `a_token_endpoint_that_wants_json_gets_a_json_body` checks the body, including a secret that needs escaping.
  Still only tried against mock endpoints, and a refresh is still triggered by a 401 alone (Linear's behaviour on
  an expired token is not confirmed).

## Browser crawl: routes and recorded requests (WP-53, 2026-12-01)

- The browser crawl follows single-page-app routes: links to `#/route` and `#!/route` are pages of their own (an
  anchor like `#top` is not), and Angular's `routerLink` is read where the app routes by fragment. Against Juice
  Shop the crawl went from 2 pages to 12.
- Every request the browser made is recorded as a `crawler` flow from the DevTools `Network` events, with status,
  size and the decoded body of text responses (`bosun_browser::observe`); the crawl's request count is the number of
  those, and each page carries the status, content type and size of its own document. Juice Shop's `/api` and `/rest`
  calls now show in the history for the scanner to work on.
- Tests: `observe` (events to exchanges, redirects, refused requests, caps, header injection, a property test),
  the driver (scripted `Network` events), the crawler (routes, reported requests) and the API's flow conversion.

## OAST CLI and DNS rebinding probe (WP-59 leftovers, 2026-12-01)

- `bosun oast status|set|clear|payload|poll|callbacks [--json]` over the project's OAST API, using `bosun-client`
  (tests in `crates/bosun/tests/client_cmds.rs`).
- `active-dns-rebinding-oast`: per target, one `GET` as recorded and two with the `Host` of fresh OAST names, to the
  same address. Reported (`low`, `firm`, CWE-346) only when all three answers are the same 2xx page of at least 64
  bytes, so redirects, errors, 421s and pages that vary or echo the host stay quiet. The first name is also a probe: a
  server that connects to or looks up its Host header is reported when the callback comes (`certain` on HTTP). It
  needs an OAST session like the other out-of-band checks and is not destructive. Testbed `/internal/console` and
  `/internal/console-safe`; tests in `crates/bosun-active/tests/oast.rs`. Left of WP-59: a run against a real
  interactsh server.

## Browser crawler, first slice (WP-53, 2026-12-01)

- New crate `bosun-browser`: the `BrowserEngine` trait, a CDP driver over a pluggable transport (WebSocket to loopback only), a pool (browser on demand, stopped when idle, page cap), and a crawler that reports with `bosun-crawl`'s types. Tested with a mock engine and a scripted transport; no real browser yet, no API/CLI/UI, the browser process is not launched by Bosun yet. Fuzz target `cdp_messages`.

## Check language: look-around and size matchers (branch `worktree-agent-a3d3b02803f411541`, 2026-11-30)

- **WP-87 (done).** Brief: add the matchers the check language lacks (a regex with look-around, or a size test on the
  body or a header), then port the three ZAP passive rules WP-50 left, keeping the attribution in `NOTICE`. Done when
  each rule has a fixture that fires it and one that does not, and the built-in count assertion is updated.
- **Look-around, with no new dependency.** The `regex` crate has none, so a regex matcher takes four optional lists,
  `followed-by`, `not-followed-by`, `preceded-by` and `not-preceded-by`. Each match of the main regex is tested against
  them on the text next to it (up to 2048 bytes each side; the patterns are anchored to the match edge). Everything
  stays linear time; at most 4096 candidate matches per regex are tried.
- **Size matcher:** `type: size` with `min` and/or `max` over a `part` (body, header, all or request), measuring the
  stored bytes (a compressed body counts by its stored size); `negative` works as for other matchers.
- **Three built-in checks** (20 in all, ZAP rules under Apache-2.0, credited in `NOTICE`): `password-autocomplete`
  (a password `<input>` without `autocomplete` off or new-password; form-level settings are not read), `sri-missing`
  (a `<script src>` or stylesheet `<link>` with an absolute or protocol-relative URL and no `integrity`; it cannot tell
  the page's own origin, so it is tentative) and `big-redirect` (a 301, 302, 303, 307 or 308 with a body of 1000 bytes
  or more; ZAP compares with the Location length, this uses a fixed size). Each has a fire and a no-fire fixture, and
  the built-in count assertion is 20. Unit tests cover the new matchers and their validation.
## Wider JWT, GraphQL and XXE checks (branch `wp-55-wider-checks`, 2026-11-30)

- **WP-55 (more):** in-band only (out-of-band variants stay with WP-59).
  - `active-xxe`: XInclude (`xxe:xinclude`, for parsers that refuse a DOCTYPE), a parameter entity that makes the parser
    load a missing file (`xxe:parameter-entity-error`, Medium and High strength) and a JSON or form body sent again as
    `application/xml` (`xxe:content-type-switch`; only a system file in the answer counts).
  - `active-jwt`: `kid` read as a path (`jwt:kid-injection`): the token is re-signed with an empty key and a `kid` of
    `../../../../../../../../dev/null`, and reported only if the server answers as it did for the original.
  - `active-graphql`: queries over GET (`graphql:get`) and as `application/x-www-form-urlencoded`
    (`graphql:form-post`), both CSRF channels; unlimited directives (`graphql:directives`); stack traces in the error of a
    syntax error (`graphql:debug-errors`).
  - **Prototype pollution is now opt-in.** It is not destructive (one inert property with a random name), but it
    cannot be undone short of a restart and a bad recursive merge can break other requests, so an unnamed scan skips
    it. Name `active-prototype-pollution` in `checks` to run it (`bosun_active::OPT_IN`). Destructive checks (stored
    XSS, file upload) are unchanged: off unless named.
  - Testbed: `/xml/import-xinclude`, `/xml/import-param`, `/api/convert` (and `-safe`), `/api/jwt-kid` (and `-safe`),
    and the GraphQL endpoint answers GET and form posts, repeated directives and syntax errors with a trace (twin: none
    of them). Tests: each new finding on its target, none on the twin; Low strength skips the parameter entity; an
    unnamed scan does not touch `/api/settings`. The XML probe builders and the token finder run in the existing fuzz
    target `active_bodies`.
  - Left: JWT key confusion and `jwk` headers, GraphQL depth and cost limits, out-of-band variants (see `roadmap.md`).
## WP-57 `bosun scan`, finished (branch `worktree-agent-a69ab33129386f20e`, 2026-11-30)

- **Brief (Phase 6, M):** a headless scan from a URL or an API definition, exit code from a severity threshold, SARIF
  output; no UI or a remote engine; recipes for GitHub Actions and GitLab CI and use as a container image. *Done when:* a
  CI job scans the testbed and fails on its planted high-severity issue.
- **Done (the rest after the first part below):**
  - The client (`bosun-client`) knows the `crawl_*` and `scan_*` events (`Event::ScanStarted`, `ScanProgress`,
    `ScanDone`, ...). Before this, any such event made `EventStream::next` return an error (the type was unknown), so
    `bosun events` could not follow a server that ran a crawl or scan. An event kind the client does not know is now
    `Event::Unknown` and is skipped. Regression test: `scan_events_parse_and_a_kind_this_client_does_not_know_is_not_an_error`.
  - `bosun scan` waits on the event stream (progress lines come from `scan_progress`, the end from `scan_done`) and polls
    only as a fallback when the stream is lost or cannot be opened.
  - The in-process engine does not serve the web UI (`ApiConfig::no_web_ui`, not a `bosun.toml` setting): every path
    outside `/api/v1` is a 404. A pure `serve --no-ui` engine has no API at all, so it cannot be driven; this is the
    smallest engine a scan can use.
  - SARIF is scoped to the scan: `GET /issues/report?scan=ID` holds only the issues that scan's findings became (matched
    by fingerprint; an unknown id is a 404, never "everything"), and `bosun scan --sarif` asks for it. The passive
    scanner's findings on the scan traffic and older issues of a remote engine's project are no longer in the file.
    Regression tests: `a_report_of_one_scan_holds_only_that_scans_issues` and the SARIF check in `scan_cmd.rs`.
  - CI: the `image` job now runs the `docs/ci.md` GitHub Actions line with the built image against the testbed and
    requires exit 2 and a SARIF with the planted SQL injection, then exit 0 for a target with only a medium finding.
    The GitLab recipe is not run in CI (it needs GitLab); it uses the same command line.
## Content and parameter discovery, the rest (branch `worktree-agent-ad3e19426d4f32aaa`, 2026-11-30)

- **WP-81 (rest, now done).** Original brief: a forced-browsing tool for paths, files and parameters from wordlists,
  with recursion, soft-404 detection and response clustering, bounded by scope and the gate's per-host rate limit,
  with a stop switch. Done when a run against the testbed finds planted hidden paths and parameters and ignores
  soft-404s.
- **Signed-in runs:** `session` on `POST /discover/runs` is the same login request as for scans and crawls (vault
  placeholders `{{vault:ID}}`, `|url`, `|json`). Every request carries the session's cookie or token, a sign-in is
  repeated when an answer says the session ended, and a failed sign-in ends the run. The login goes through the gate
  and is not recorded as a flow. The testbed has `/app/ledger`, which exists only for a signed-in session.
- **A wordlist from a file or the vault:** `wordlist` (`name`, `limit`) reads a file below `api.wordlist_dir` with the
  Intruder's rules (plain relative path, symlinks resolved, regular files only); `vault_wordlist` takes one word per
  line from a vault entry's secret. Lines that are not single tokens are left out; a list with no usable word is a
  400 (it never falls back to the built-in list silently). Both add to `words`; at most 100000 in all. The audit
  entry says that a file, a vault entry (by id) or a login was used, never what it held.
- **A bigger built-in list:** about 700 paths (leftover files, dotfiles, backups, admin and API endpoints,
  framework and monitoring consoles, CMS and CI paths) and about 400 parameter names.
- **Parameter batches:** `batch` (1 to 100) sends that many names in one request. A batch whose answer differs from
  the baseline (made of random names, as many as the batch) is split in halves until single names are left, so only
  single-name requests become hits and a 60-name list with one real name takes a fraction of the requests. The UI
  panel has fields for the batch size, a wordlist file, a vault wordlist and a login.
- **Fixed on the way:** a name shorter than three characters, or a parameter name that is also part of the page
  (`body`), was taken out of the answer before comparing and made every answer differ from the baseline; names are now
  only taken out when the page echoes the request.
- Left: the tool still has its own small sender rather than reusing Intruder's engine and the crawler's queue (no
  behaviour depends on it).

## Pipeline improvements (branch `ci-improvements`, 2026-11-30)

- **Speed:** a build cache (`actions/cache`, per job and per lockfile, no incremental builds) on the Rust, Windows, desktop, footprint, e2e, fuzz and coverage jobs; `cargo-fuzz` and the
  fuzz workspace build are cached; per-target fuzz corpora are kept between runs; a newer push to a pull request cancels
  the older run; every job has a time limit.
- **Checks added:** rustdoc with warnings as errors (two broken doc links fixed), `cargo-machete` (removed the unused
  `http-body-util` and `thiserror` from `bosun-api` and `tracing` from `bosun-desktop`; `md-5` is ignored because its
  library is `md5`), dependency review on pull requests, line coverage on main and weekly, `actionlint` and `zizmor` on
  the workflows, and a `--version` run of every release binary on its own runner.
- **Hardening found by zizmor:** `persist-credentials: false` on every checkout, no template expansion of step outputs
  in shell, no package-manager cache in the release UI build, a seven-day Dependabot cooldown.
- **Only allowed actions:** this repository may run only GitHub's own actions plus a short list (`docker/*`, Trivy, cosign), so
  the new tools (cargo-machete, cargo-llvm-cov, actionlint, zizmor) are downloaded as releases and checked against pinned
  SHA-256 hashes, like cargo-deny. The OpenSSF Scorecard action is not on the list, so there is no Scorecard run.
- **Evidence kept on failure:** the fuzz crash input, and the engine's output next to the Playwright traces.

## More ZAP-derived passive checks and library entries (branch `wp-50-more-checks`, 2026-11-30)

- **WP-50 (rest, done):** eight more passive checks in the existing YAML check language, each with a positive and a
  negative fixture and a `source` block naming the ZAP rule (Apache-2.0, credited in `NOTICE`): `x-aspnet-version-header`,
  `x-debug-token-header`, `backend-server-disclosure`, `java-serialized-object` (response body or request),
  `application-error-disclosure` (PHP and ASP.NET errors), `server-page-source-disclosure` (ASP and JSP),
  `git-metadata-disclosure` (`.git/config`, `.git/HEAD`) and `loosely-scoped-cookie`. Seven entries added to the
  vulnerable-library table, in the same `Lib` format: jquery-validation (<1.20.0), knockout (<3.5.0), chartjs
  (<2.9.4), marked (<4.0.10), datatables (<1.11.3), mathjax (<2.7.10) and prism (<1.25.0), with the ranges checked against
  the upstream Retire.js data; the version-range test
  covers a vulnerable and a fixed version of each. Not ported because the check language cannot express them
  (no look-around or size matchers) at the time: password autocomplete, Sub Resource Integrity missing and big redirects, done in WP-87 below.

## Scan queue and Scans panel (branch `worktree-agent-afb5eb92bf237c394`, 2026-11-30)

- **WP-54 (queue and live progress):** migration 13 adds `scan_queue`. Scans beyond the two running slots now wait
  (state `queued`, up to 50 in all, a 429 past that) and start oldest first; before, the third was refused. Each accepted scan's
  request (targets, options, login macro) is kept in the project file sealed with the data key until it ends. After a
  restart, waiting scans start again (audit `scan.restore`) and one that was running is listed as failed; opening
  another project stops the running scans and clears the list. Stopping a waiting scan ends it without a request.
  `scan_started` now means "accepted"; `scan_progress` with zero units marks a queued scan starting. New Scans panel
  (`scans`): queue URLs with strength, request cap, named checks and an optional sign-in with vault secrets; progress
  bars driven by `scan_*` events (a 5 s poll as a fallback), pause, resume, stop or remove, findings and refused targets.
  Tests: three API tests (`tests/scanqueue.rs`: a third scan waits and starts when a slot frees, a waiting scan stopped
  never runs, waiting scans come back with their project), a store unit test, an e2e test for the panel.
- **WP-56:** the API, the Access matrix panel, vault-backed login macros in scan and crawl requests, and matrix findings
  saved as issues were already in (see the entries below); the roadmap now lists only what is really left.

## Scanner insertion points (branch `wp-54-insertion-points`, 2026-11-30)

- **WP-54 (insertion points):** the scan engine reads four more places for values, all through the same request
  path (`Gate::check`, request cap, `scanner` flows) and with no new dependency:
  - **XML bodies** (`application/xml`, `text/xml`, `*+xml`): every text node and attribute value (`xml:#n`). Entities
    are resolved when read and a payload is escaped (`&`, `<`, `>`, and quotes in attributes) when written, as a real
    client would. Comments, CDATA, processing instructions, the DOCTYPE and `xmlns` are left alone.
  - **Multipart bodies** (`multipart/form-data`): every text part (`multipart:<name>`); file parts and part headers are
    untouched. The body is written again with CRLF; the file-upload check is unchanged.
  - **Nested encodings:** a value in a query, form, JSON, GraphQL, XML, multipart or cookie point that is Base64
    (standard or URL-safe, padded or not) of text, a JSON document, or Base64 of a JSON document gets a point per layer
    or JSON leaf, such as `query:token>base64` or `cookie:s>base64>json:/user/name`; the payload is put in and the value
    encoded again in the same style. The encoded value itself is not tested then. Short values and Base64 that does not
    decode to clean text are not layers, so ordinary words are not decoded.
  - **GraphQL variables:** a JSON body (or batch) whose `query` starts like a GraphQL document gets
    `graphql:/variables/...` points; the query text and operation name are not values. A GET request's `variables`
    parameter is covered by the nested JSON point. A numeric variable is replaced by a string, so a typed schema may
    refuse it.
  - Limits: bodies over 1 MiB stay raw; 64 values or parts per body; 64 KiB per nested value; 40 points per request
    as before.
  - Testbed: `POST /xml/echo`, `POST /multipart/echo`, `GET /nested/b64`, `/nested/json`, `/nested/b64json` and
    `POST /graphql-vars` (reflected XSS after decoding), each with a `-safe` twin. `tests/bodies.rs` finds all seven
    points, keeps the twins quiet, shows the gate refuses every kind outside the scope, and checks escaping, files,
    GraphQL text and plain values. Fuzz target `active_bodies` (CI matrix and `fuzz/Cargo.toml`).

## Intruder results: query and export (branch `wp-47-intruder-rest`, 2026-11-30)

- **WP-47 (part: server-side export and WP-75 reuse):** `GET /intruder/attacks/{id}/results` takes `q=`, a history query
  (WP-75) run on the flow recorded for each result; `GET /intruder/attacks/{id}/export?format=csv|json|ndjson&q=` builds the
  file on the server (viewer role, up to 250,000 rows, `x-bosun-truncated` when cut, formula cells defused). `bosun-client`
  has `intruder_results_query` and `intruder_export`; the CLI has `bosun intruder export ID` and `--query` on `intruder run`;
  the Intruder panel has a query line and "Download CSV/NDJSON". Tests: store, API (filter, export, errors, 401), CLI and an
  e2e step. Intruder queries also take `payload:` (a payload contains the text) and `length:` (the recorded response
  length); `bosun intruder run` writes the engine's file instead of building its own CSV (it now has a `position` column).
  Documented in `docs/query-language.md`. With the payload sources of the branch below, WP-47 is done.

## Intruder: earlier-attack payloads (branch `intruder-earlier-results`, 2026-11-29)

- **WP-47 (part):** a payload set can take its values from an earlier attack in the same project
  (`{"type":"previous_attack","attack_id":N,"field":{"type":"payload"|"extract","index":0},"status":200,"matched":0}`):
  the payloads that attack used or the values its grep extract rules pulled out, optionally only from rows with one
  status or where one grep match rule hit, each value once, in first-seen order. The API resolves it to a list when
  the plan is built (`/intruder/plan` and `/intruder/start`); the stored configuration keeps the original source, so
  the attack opens and re-runs against the earlier attack's results as they are then. The engine refuses an
  unresolved source. An attack that does not exist is a 400. The Intruder panel has an "Earlier attack" source, and
  `bosun intruder run` takes it in the plan file. Tests: `previous_values` and the refusal in `bosun-intruder`, and
  `a_payload_set_can_draw_on_the_results_of_an_earlier_attack` in `crates/bosun-api/tests/intruder.rs`.

## Intruder: recursive grep (branch `intruder-earlier-results`, 2026-11-29)

- **WP-47 (part):** a `recursive_grep` payload source (`{"initial":"a","extract":0,"count":50}`) chains requests: the
  first uses `initial`, each later one the value grep extract rule `extract` found in the previous response. The
  attack sends one request at a time whatever its concurrency, and the chain ends (the rest counted as skipped) when
  a response has no value or a request fails. Battering ram and pitchfork only; one chain per attack; the API and the
  engine both refuse a rule number that does not exist. The preview of `/intruder/plan` shows only the first payload,
  since the rest depend on responses. Tests: three in `crates/bosun-intruder/tests/attacks.rs` (chaining and order,
  early end, refusals) and one API test.

## Intruder: wordlist files (branch `intruder-earlier-results`, 2026-11-29)

- **WP-47 (part, SecLists support):** `api.wordlist_dir` names a directory of wordlist files; a `wordlist` payload
  source (`{"type":"wordlist","name":"Discovery/Web-Content/common.txt","limit":1000}`) uses the lines of one of its
  files, and `GET /intruder/wordlists` lists them (the panel shows a file picker when the server has the directory).
  The API reads the file and turns it into a list when the plan is built. Path rules, size limits and the remaining
  gap are in `docs/threat-model.md` ("Intruder wordlist files"). Tests: `bosun-api/src/wordlists.rs` (listing,
  blanks, limits, `..`, absolute paths, symlinks) and two API tests.

## Proxy: header-name case after an edit (branch `intruder-earlier-results`, 2026-11-29)

An intercepted request that is edited before forwarding now goes out with the header names as the edit wrote them
(a header the edit adds as `X-Added-By-EDIT` keeps that case), and names the edit left in lower case get the casing
the client used. The editor shows names in lower case because the proxy builds the text from parsed headers, and
hyper keeps the real casing in a private map. So the edited head is run through hyper's own parser, and the
client's casing is read back by serialising its headers with hyper's client. No new dependency. WP-33 is finished
apart from the items that depend on other work packages (client certificates, SNI in `bosun_http::Engine`, Repeater
WebSocket inflation).

## Release workflow and containers (PRs #47 to #49, 2026-11-28; v0.2.0)

- **WP-69 (done):** `release.yml` runs on a `vX.Y.Z[-rc.N]` tag or by hand. It re-runs CI, builds the web
  UI once, builds the binary for Linux, macOS and Windows on x86_64 and aarch64 (native runners), packs each with the
  licence and example config, builds the image per architecture on native runners and merges them into one multi-arch
  tag (`latest` and the minor tag follow stable releases only), generates a CycloneDX 1.5 SBOM
  (`.github/actions/sbom`, `cargo-cyclonedx` verified against a pinned SHA-256), writes `SHA256SUMS`, signs every file
  and the image digest with keyless cosign, and publishes a GitHub release (pre-release for `-rc`). A manual run does
  everything except publish. The weekly CI run uploads a fresh SBOM. `docs/releases-verify.md` says how to verify. Proven by the `v0.2.0-rc.1` and `v0.2.0` runs, which produced six
  binary archives, the SBOM, checksums and signatures.
- **WP-24 (most of it):** fully qualified base image names, `deploy/podman/bosun.container` and `bosun-data.volume`
  (Quadlet: read-only, no capabilities, `:U` volume, health command, optional data-key secret, `AutoUpdate=registry`),
  a rootless Podman CI job (Docker-format build, smoke test, restart, Quadlet dry run when the generator exists), and
  `docs/containers.md` (Docker, rootless, Podman, SELinux, secrets, networking, reverse proxy).

## Technology fingerprints and known-vulnerable components (branch `wp-43`, 2026-11-27)

- **WP-82 (first slice):** `bosun_checks::components` reads the `Server`, `X-Powered-By`, `X-AspNet-Version` and
  `X-Generator` headers, framework cookie names, `<meta name="generator">` and versioned `<script src>` file names from
  every recorded flow (the passive scanner runs it with the other checks) and raises `technology-fingerprint` (Info; a
  disclosed version is CWE-200) and, per advisory that covers the version, `vulnerable-component` (the advisory's own
  severity, Tentative, with a note that a package may have back-ported the fix). `bosun_checks::advisory` holds the
  OSV-style database (introduced, fixed, last affected) and the offline feed: a JSON file with a detached Ed25519
  signature over its exact bytes, verified with `ring` against keys the admin trusts, content-checked (sizes, product
  names, severities, numeric versions, `http(s)` links only) and ordered by `sequence`, so an old validly signed feed
  cannot be put back. A small database ships with the program (Apache 2.4.49/2.4.50, nginx before 1.20.1, PHP-FPM
  RCE branches); a loaded feed replaces it. `GET /advisories`, `PUT /advisories/trust`, `POST/DELETE /advisories/feed`
  (admin to change, audited, refusals too); the stored feed is verified again at every load, so changing the keys or
  editing the project file by hand cannot make an unsigned feed count. Loading a feed queues a rescan of the recorded
  traffic. `bosun advisory keygen|sign` make keys and signatures (a feed the engine would refuse is not signed). Fuzz
  target `advisory_feed`. No request ever leaves the machine for a lookup.
- **WP-82 (done, 2026-11-30):** three more parts.
  - *Technology panel* (`web/src/pages/Technology.svelte`, id `technology`, with its own `technology.*` commands): the
    fingerprints per site with the advisories that cover each version, a filter for vulnerable ones, the database in
    use (built-in or feed, sequence, date), a rescan, and for an admin loading a signed feed file and trusting a key
    through the existing audited endpoints. The evidence excerpt is the shared `IssueEvidence.svelte` (moved out of
    the Issues panel); the grouping is `web/src/lib/technology.ts` with unit tests.
  - *Back-port awareness:* the banner's distribution (`(Ubuntu)`, `4ubuntu2.19`, `.el8`, `.amzn2`) and package
    revision are read; an advisory may list `backports` (distribution and first fixed package version, checked
    by `package_cmp`, a dpkg/rpm-style comparison). A package at or past the fix raises nothing; an older one is
    reported and says so; a distribution package with no revision or no known fix is lowered one severity and
    tells the tester to check the distribution's tracker. Fuzz target `components` covers the fingerprint code.
  - *Release:* the `advisory-feed` job in `release.yml` merges `crates/bosun-checks/src/advisories/*.json` into
    `bosun-advisories.json` (sequence is the UTC time), has `bosun advisory sign` check and sign it with the
    `ADVISORY_SIGNING_KEY` secret, verifies it with `bosun advisory verify`, and `publish` adds the cosign keyless
    bundle and the checksum. A tag build fails without the secret; a test run checks the feed with a throwaway key.
    New `bosun advisory pubkey|verify`. `docs/releases-verify.md` says how to use it.
  - Left: advisory content beyond the starter set (an OSV importer), and minisign-format signatures (its default
    mode hashes with BLAKE2b, which needs a new dependency; the detached Ed25519 signature plus cosign cover the need).
    The repository secret `ADVISORY_SIGNING_KEY` must be created by the owner, and the e2e UI test for the panel was
    not written or run here.

## Content and parameter discovery (branch `wp-43`, 2026-11-27)

- **WP-81 (first slice):** `bosun-discover` (paths below a directory, with optional extensions and recursion into the
  directories found, or parameter names on one page; `GET` or `POST`), `POST/GET /discover/runs`,
  `GET /discover/runs/{id}`, `POST .../stop` (tester to start and stop, audited, two runs at once) and a "Discover
  content" panel. It first asks for random names that cannot exist to learn what "not found" looks like, so a soft 404
  (200 for everything) gives no hits and an echoed name does not count as a difference. A page that varies from request
  to request earns a size tolerance; a steady one needs an identical answer to match. Hits with the same answer are
  clustered, and a cluster of eight or more is dropped as a wildcard and counted. Every request goes through the gate
  and its per-host rate limit; a refused request ends the run with the reason; only hits are recorded as flows (source
  `intruder`). Testbed: hidden `/admin/` (redirect, nested paths, a 403), `/.git/HEAD`, `/backup.zip`, a soft-404
  directory `/ghost/` with one real page, and `/tool?debug`. Left: see the roadmap row (it does not reuse the Intruder
  engine or the crawler queue; it has its own small sender).

## Active checks rest and the credential vault (branch `wp-43`, 2026-11-26)

- **WP-55 (rest):** `active-xxe`, `active-file-upload` (destructive), `active-jwt`, `active-deserialization`,
  `active-prototype-pollution`, `active-graphql`, `active-session` and `active-tls`, each with a planted testbed target
  and a safe twin. TLS probes go through `Gate::check`. Prototype pollution sets one inert property and is not marked
  destructive.
  - **WP-55 (leftovers):** `active-jwt` adds `jwt:key-confusion` (an RS256 token forged as HS256 with the published
    public key as the secret, three PEM layouts) and `jwt:jwk-injection` (HS256 signed with a key in the token's own
    `jwk` header); `active-graphql` adds `graphql:depth` and `graphql:cost`. Testbed: `/api/jwt-rs`, `/api/jwt-jwk`,
    `/.well-known/jwks.json`, a limit-less `/graphql`, each with a `-safe` twin. `jku` is left for WP-59.
- **WP-68:** sealed `vault` table (migration 10), `/vault` API (admin writes, audited, masked hints only), client
  methods and a Vault panel. Tests show secrets absent from the project file and API responses. Client certificate
  passwords are not stored, so nothing migrated. `vault::open_secret` is ready for WP-56 and WP-59.

## Phase 3, track A (branch `wp-43`, 2026-11-25)

- **Priority batch** (`wp-43`, 2026-11-26).
  - **WP-20** Data key in the OS keychain: `data_key_store = file|keychain` (`BOSUN_DATA_KEY_STORE`), `OsKeychain` via `keyring`, `bosun key migrate --to keychain|file` (same bytes, checked before the old copy is removed), `doctor` reports the location; desktop defaults to the keychain. Tested with an in-memory keychain; the real OS keychain is untested.
  - **WP-33** Client certificates: migration 8 `client_certs`, PEM or PKCS#12 (`p12-keystore`), key sealed and never returned, `GET/POST /client-certs` and `DELETE /client-certs/{id}` (admin, audited `clientcert.add|remove`), used by the proxy upstream and `bosun_http::Engine`; fuzz target `client_cert`; Settings form.
  - **WP-54** Active scan engine (first slice): `bosun-active` (insertion points, strength, queue, pause/resume/stop, request cap, SQLi and reflected XSS), `bosun-testbed`, `/scan/*` API (tester to change, audited; findings become issues; probes recorded as `scanner` flows), fuzz target `active_targets`. The WP-52 crawler is tested against the testbed, which completes WP-52.
  - **WP-85** (part) `GET /issues/{id}/tracker?tracker=github|jira|linear`: title, Markdown body, labels and create-issue JSON; tester, redacted by default, audited `issues.tracker_export`; no outbound request.
  - **WP-85** (part 2, `wp-85-push`) Push to GitHub, Jira or Linear: `GET/PUT /trackers` (settings, admin, audited `trackers.update`; credentials are vault ids), `POST /issues/{id}/push` (tester, audited `issues.tracker_push` including failures). The request uses the raw engine with `Gate::restricted_to(allowed hosts)`; a host off the list, or a private address a rule does not allow, is refused. Client methods `trackers`, `put_trackers`, `push_issue`; fuzz target `tracker_answer`. Tested against a mock tracker on loopback; never against the real services. Left: UI, CLI, remembering the created link.
  - **WP-85** (part 3) The created link is kept per issue and tracker (`issue_links`, project schema 14), so a second push sends nothing and returns it (`already`); `GET /issues/{id}/links`; Settings form for the trackers and a push button on an issue; `bosun issue push ID --tracker T`. Left: other authentication.
  - **WP-85** (part 4) Bearer authentication (`auth: bearer`: Jira Server/Data Center personal access tokens, OAuth access tokens) and OAuth refresh on a 401 (`oauth`: token endpoint on the allowed list, refresh token and client secret as vault entries, rotated secrets written back, audited `trackers.oauth_refresh`). The link check, send and stored link run under one lock (two simultaneous pushes reach the tracker once). End-to-end `bosun issue push` test against a mock tracker. Not verified against the real services' token endpoints.

- **Leftovers batch** (`wp-43`, 2026-11-26).
  - WP-33: `upstream_sni` applies in `bosun_http::Engine` (Repeater, Intruder, Sequencer, scanner); Repeater WebSocket messages are recorded inflated (`bosun_http::ws::WsRecorder`).
  - WP-38: per-listener `max_connections`, enforced at accept, live, audited.
  - WP-49: `IssuesChanged` event replaces polling; evidence is highlighted in the flow viewer as plain-text spans (raw view only).
  - WP-52: `crawl_started`, `crawl_progress` (4 a second at most) and `crawl_done` events; `/crawl` integration tests.
  - WP-60: `introspection_url` (through the gate, 403 out of scope) and `store_responses` (HAR and Burp responses become `import` flows).
  - WP-50: email-disclosure, suspicious-comments, sensitive-info-in-url and php-source-disclosure checks; jquery-ui, underscore, dompurify, axios and vue added to the library table.
  - WP-47: UI forms for dates, character substitution and built-in wordlists; `/intruder/plan?limit=` up to 1000 requests.

- **WP-52 Spider API, CLI and UI** (`wp-43`, 2026-11-26). `POST/GET /crawl/crawls`, `GET /crawl/crawls/{id}`, `POST .../stop` (tester to start and stop, audited; every request through the gate; pages recorded as flows with source `crawler`; POST forms only with `submit_post_forms`; jobs in memory, 2 at once). `bosun crawl run`, and a Spider panel. Left: `crawl_*` events (the UI polls), a Rust integration test, the testbed run (WP-54).
- **WP-50 Custom checks** (`wp-43`, 2026-11-26). Migration 7 adds `checks`; `/checks` routes to list, add, validate, replace, enable and delete (tester, audited, at most 200 per project); the scanner reloads them on change; a Checks panel with a "Rescan history" button. New built-ins: `jwt-weak-secret` (never copies the secret), Referrer-Policy and Permissions-Policy checks. Left: more ZAP ports and a larger library table.
- **WP-60 Import panel** (`wp-43`, 2026-11-26). Import panel with dry-run preview (plain text only); Repeater tabs refresh after an import. Left: live GraphQL introspection through the gate, HAR and Burp responses.
- **WP-27 Storage layout v2 and benchmarks** (`wp-43`, 2026-11-27). Migration 11: generated `ext` column with an index. Migration 12: each message's head is stored compressed on the flow row and only the body in `blobs`, shared by hash and counted in `blobs.refs`, so `delete_flows` touches only the deleted flows' blobs; flows written earlier keep their whole-message blob and still read. `host:` stays "contains" with no index. `cargo bench -p bosun-store` (1M flows; `BOSUN_BENCH_FLOWS=50000` in the CI `footprint` job, budgets in `footprint-budgets.json`): latest 100 in 0.12 ms, extension filter 0.8 ms, one flow 0.04 ms, delete 1,000 flows 0.3 s, flat from 20k to 1M. Messages 314 bytes per flow against 582 before (46% less); the file is 5.6 KB per flow because the full-text index holds about 4.7 KB. Left: old flows are not repacked, and the full-text index size (WP-29 decides whether it becomes optional).
- **WP-33 protocol gaps** (`wp-43`, 2026-11-26, finished 2026-11-30). `permessage-deflate` WebSocket messages are recorded inflated (bomb-capped, corrupt data kept raw and flagged); `proxy.upstream_sni` overrides the upstream server name per host (restart-only); client certificates, SNI in `bosun_http::Engine` and Repeater WebSocket inflation (`bosun_http::ws::WsRecorder`) are in; edited requests keep header-name case (see "Proxy: header-name case after an edit" above). Last addition: a test that sends a 16 MiB decompression bomb through the Repeater's recording (cut at 1 MiB, flagged). WP-33 is done.
- **WP-79 gRPC, Protobuf and GraphQL views and rules** (`wp-79`, 2026-11-27). New Decoder operations: `protobuf_decode`/`protobuf_encode` (field numbers and wire types as text, like `protoc --decode_raw`, and back), `grpc_decode`/`grpc_encode` (frames as `@message`, `@message compressed gzip|deflate|zstd`, `@message compressed` (unknown algorithm, as hex), `@raw` and `@trailers` sections, and back) and `graphql_decode` (query and variables apart). Compressed gRPC messages are unpacked (bomb-capped) and shown as fields, and packed again with the same algorithm on the way back. A `.proto` schema (`bosun_codec::Schema`: messages, nested types, enums, `oneof`, `map<,>`, `service`/`rpc`; imports and unknown types are skipped, so those fields stay numbered) gives fields their names and types: `id: -7`, `tier: GOLD`, `home { city: "Oslo" }`, and a field can be written by name when encoding. `POST /decoder/apply` takes `schema`, and `message` or `rpc` (a call path like `/pkg.Service/Method`, with `response` for the reply's message); `GET`/`PUT /proto/schema` keep one schema in the project (tester, audited). The message viewer's Pretty view shows gRPC, gRPC-Web and GraphQL bodies this way, with names when the project has a schema; the Repeater editor has a `gRPC` view that edits the messages as text and rebuilds the frames (Content-Length is the existing "Update Content-Length" option); the Decoder page has a schema box with "Save to project". A body rule takes an optional GraphQL operation name (`operationName`, or the name in the query) and fires only on that operation; the Rules page has a column for it. Fuzz target `grpc_graphql` (also schemas and typed text); property tests that typed text reads back. Tests: API (schema by call and direction, bad schema and unknown message are 400, gzip round trip), e2e (a recorded gRPC response in the viewer, a saved schema naming its fields, a Repeater edit rebuilding the frames).
- **WP-56 signed-in scans and crawls, matrix issues, Send to matrix** (`wp-43`, 2026-11-27). `session` on `POST /scan/scans` and `POST /crawl/crawls` signs in with a login request whose body or headers may name vault entries (`{{vault:ID}}`, `|url`, `|json`), keeps the session's cookies or token on every request, signs in again when an answer looks expired, and ends the run on a failed sign-in. The crawler gained `crawl_with_session`. `save_issues` on the matrix saves findings as issues. History's menu has "Access matrix", the Spider has a "Sign in first" row, and the Access matrix panel has "Save findings as issues". Tests: the API test crawls and scans the logged-in testbed area with a vault password and stops on a wrong one; the matrix test saves one issue once; an e2e test sends a flow to the matrix.
- **WP-56 API and UI** (`wp-43`, 2026-11-27). `POST /auth-matrix` runs the matrix over recorded flows; an account's header can come from a vault entry (opened on the server, never returned). The Access matrix panel takes accounts and `flow-id owner [allowed] [label]` lines and shows findings and the grid. The matrix types carry `Authz` schema names, because plain `Row`, `Cell` and `Finding` collided with existing schemas. Test: the planted IDOR is found with one account's cookie from the vault and the safe twin is not.
- **WP-56 `bosun-auth`, engine** (`wp-43`, 2026-11-27). The authorisation matrix replays each recorded request as every account and as nobody, and flags another account (or nobody) getting the owner's answer; `Session` signs in with a login macro (cookies, or a token from the body or a header), signs in again when an answer looks expired (status, login redirect, body text), and stops after a failed sign-in so a wrong password is not tried over and over. `scan_with_session` keeps an active scan logged in. The testbed gained a logged-in area (login, per-user orders with a planted IDOR, an admin page with no role check, and safe twins). Tests: the matrix finds both planted bugs and nothing on the twins; a scan re-signs in once after the session was ended and is bounced everywhere without a session; bad credentials stop the scan with the reason. Left: API and UI, vault credentials, browser-recorded logins (see `roadmap.md`).
- **WP-31 transparent HTTPS** (`wp-43`, 2026-11-27). With `invisible` on, a listener peeks at the first byte of each connection; a TLS ClientHello is intercepted like a CONNECT, with the host from the SNI, and a certificate issued for that name. On Linux the listener also reads the firewall's original destination (`SO_ORIGINAL_DST`, IPv4 and IPv6, through the safe `nix` wrapper): the port comes from it (so non-443 TLS and non-80 plain HTTP work), and a hello without an SNI falls back to the original IP. Without a redirect (or off Linux) the port is 443/80 and an SNI-less hello is closed. Test: HTTPS sent straight to the listener, recorded as a flow. Not tested: a real iptables/nft REDIRECT (needs root).
- **WP-38 listeners and live reload** (`wp-43`, 2026-11-26). Several proxy listeners with their own address, invisible mode, pass-through, credentials and client allowlist, added, changed and removed live (`/proxy/listeners`, admin, audited, passwords sealed with the data key, kept across restarts). `GET`/`PUT /proxy/config` changes body limits, timeouts, HTTP/2, out-of-scope recording and the connection limit live; restart-only keys get 409. Settings panel in the UI. Left: per-listener connection caps.
- **WP-50 Check language and passive checks** (`wp-43`, 2026-11-26). New crate `bosun-checks`: versioned YAML check language (matchers, extractors, templates, OAST hooks), a Nuclei `http` subset importer that keeps licence notices, five YAML and eight code passive checks (mixed content, vulnerable JS libraries, JWT, cacheable sensitive responses, open redirect hints), each with positive and negative fixtures; `bosun-scan` runs them. Fuzz target `check_language`. Left: stored custom checks, API and UI.
- **WP-51 Reports** (`wp-43`, 2026-11-26). New crate `bosun-report`: HTML (no script, CSP), JSON, SARIF 2.1.0 (validated against the schema), JUnit and Markdown, redacted by default. `GET /issues/report` (always an attachment with `sandbox` CSP; `redact=0` needs tester and is audited), `bosun report`, a "Save report" button, and a Playwright test that the HTML runs no script. The global CSP layer now keeps a handler's own policy.
- **WP-60 Imports** (`wp-43`, 2026-11-26). New crate `bosun-import`: OpenAPI 3 and Swagger 2, GraphQL introspection, Postman, HAR, URL lists and Burp XML, with size, depth and entity limits. `POST /import` (tester, audited, `dry_run`) saves Repeater tabs; nothing is sent. `bosun import`. Fuzz target `import_formats`. Repeater tab cap is 500. Left: UI screen, live introspection, responses.
- **WP-49 Passive scanner and issues view** (`wp-43`, 2026-11-26). New crate `bosun-scan`: reads flows in batches on its own thread, queued by a `scanned` mark so backlog, imports and restarts are one case; 13 passive rules; issues are deduplicated by fingerprint and count repeats; migration 6 adds `issues`. `GET /issues`, `GET`/`PATCH /issues/{id}`, `POST /issues/rescan` (status changes and rescans audited), and an Issues panel with filters, grouping, evidence and triage. Left: no proxy-speed benchmark with the scanner on, the panel polls every 5 s, and the flow viewer does not highlight evidence.
- **WP-38 part 1 and WP-28 leftover** (`wp-43`, 2026-11-26). Response interception rules: a filter on status, MIME, header or body text and "request was held", at `GET`/`PUT /intercept/response-filter` (audited, saved per project), with an Intercept page form. History gets sortable TTFB (store migration 5) and request-size columns. A streamed request answered before its upload ends is now stored whole when the upload ends (300 s cap).
- **WP-26 keychain and Intruder CLI** (`wp-43`, 2026-11-26). `bosun login` stores the token in the OS keychain (`keyring` 3, vendored), falling back to the 0600 file; `BOSUN_KEYCHAIN=off` forces the file. Intruder gains `dates`, `char_substitution` and `builtin` sources, and `bosun intruder run PLAN.json [--format csv|json] [-o file] [--exact]` (formula-safe CSV).
- **WP-52 Spider engine** (`wp-43`, 2026-11-26). New crate `bosun-crawl`: follows links, frames, resources, redirects and GET forms; reads robots.txt and sitemaps; bounded by depth, pages and concurrency. Every request goes through `Engine::send`, so the gate decides. POST forms are listed, not sent, unless enabled. Fuzz target `crawl_html`. No API, CLI or UI yet.
- **WP-28 Proxy hot path** (`wp-43`, 2026-11-26). `new_flow` no longer re-parses (method, path, version and status are
  passed through); bodies stay `Bytes`; a request that isn't recorded, held or touched by a rule isn't serialised; request
  bodies stream with a capped tee for the record when intercept and request-body rules don't need them (413 and 503
  admission kept); flow ids are reserved only for recorded or held flows. Criterion benchmarks in
  `crates/bosun-proxy/benches`: 4 MiB upload 5.2 to 1.8 ms, 4 MiB download 8.3 to 6.9 ms, small GET unchanged (~167 µs).
  Left: a streamed request recorded before its upload ends is stored with only the part captured so far.

- **WP-23 Server mode** (`wp-43`, 2026-11-26). `GET /healthz` and `bosun healthcheck` (with `api.tls` on it only checks
  that the port accepts connections); `BOSUN_ADMIN_USER`, `BOSUN_ADMIN_PASSWORD_FILE` and
  `BOSUN_BOOTSTRAP_TOKEN_FILE` create the first admin and a full API token at start-up (audited; ignored once any user
  exists); `password_file` for `proxy.auth` and `proxy.upstream`; `BOSUN_LOG_FORMAT=json`; an optional unauthenticated
  Prometheus `/metrics` on its own listener (`metrics_listen`, off by default). The memory budget already followed the
  cgroup limit. Dockerfile healthcheck and a CI container smoke test (not run locally: needs Docker).

- **WP-32 CA management** (`wp-43`, 2026-11-26). `bosun ca rotate [--permit-domain D]...` creates a new CA, keeps the
  old certificate in `ca/previous/` and deletes its key (restart needed; the launched browser takes the new pin on its
  next launch). `--permit-domain` makes a name-constrained CA (all IP addresses excluded). `doctor` warns 30 days
  before expiry and fails after; `ca info` and `/ca` show expiry and constraint, and Settings warns. The constraint is a
  flag, not taken from the scope automatically.

- **WP-26 CLI client commands, first part** (`wp-43`, 2026-11-26). `history list|search|show|export` (HAR 1.2 and
  ndjson), `scope get|set|add`, `rules get|set|import`, `intercept on|off|status|queue|forward|drop`, `events
  [--follow]`, `ca export --server/--profile`, and `--json`, `--ndjson` and `--quiet` output; `history search` exits 4
  when nothing matches. An integration test runs each command against a live engine. Left: the OS keychain.

- **WP-47 Intruder, first part, and the rest of WP-43** (`wp-43`, 2026-11-26). The `bosun-intruder` crate: sniper, battering
  ram, pitchfork and cluster bomb; payload sources list, numbers (decimal or hex), brute force, null payloads and case
  changes; processing (prefix, suffix, encode and hash through `bosun-codec`, regex replace, skip rules); a pool
  with concurrency, delay, retries and a stop switch, sending through the Repeater's engine so the gate, the per-host
  rate limit and the memory budget apply (a request the limit holds back is retried for up to 60 s). Limits: 1M
  requests, 20 positions, 200k list items, three attacks at once. Results go to the project (migration 4 of the
  project file) and over the event stream; an attack found running at open is marked interrupted. API under
  `/intruder/*` (tester to run, viewer to read; start, stop and delete audited), the Intruder panel (position markers,
  grep match and extract, sorting, filter, CSV and JSON export) and the `intruder_plan` fuzz target. "Send to
  Intruder" is in the History menu and the Repeater, which finishes WP-43. Left: see WP-47 in the roadmap.

- **WP-48 Sequencer** (`wp-43`, 2026-11-26). The `bosun-sequencer` crate (pure, bounded, fuzzed): FIPS 140-2 monobit, poker,
  runs and long-run tests, character-level and bit-level analysis, an entropy estimate, counter and repeat
  detection and a verdict (excellent, good, poor, not random; under 100 tokens is marked unreliable). Token
  extraction from a header, a cookie or a body regex. API: `POST /sequencer/analyze` (viewer) and a live capture
  job (`/sequencer/capture`, status, stop; tester) that sends through the Repeater's engine, so the gate, the
  rate limit and the recording apply. Sequencer panel with Export JSON. Not done: captured requests are recorded
  with the Repeater's source, regexes run on the raw body (no chunked or gzip decoding), captures are kept in
  memory only.

- **WP-39 TOTP second factor** (`wp-43`, 2026-11-26). RFC 6238 (SHA-1, 6 digits, 30 s, previous/current/next step) with
  constant-time comparison and a per-account replay guard. Enrolment is enforced only after a first valid code, which
  also returns 10 one-time recovery codes (stored as SHA-256 hashes). Secrets are sealed with the install's data key.
  `POST /auth/login` answers `second_factor: totp` with a pending token (5 minutes, bound to the client address, five
  tries) and `POST /auth/login/totp` completes the sign-in. Code attempts share the login limiter plus 10 failures
  per account. Admins can reset a user's factor (`DELETE /users/{id}/totp`, `bosun user totp-reset`) and require one
  of all password accounts (`PUT /auth/totp/required`). The sign-in page, Settings and `bosun login` handle the second
  step. Not done: SSO sessions and the desktop login ticket are never asked for a code; API tokens made before
  "required" was switched on keep working; pending sign-ins are in memory, so a restart drops them; no per-user
  indicator in the users list. Migration 4 of the account database.

- **WP-25 CLI local admin commands** (`wp-43`, 2026-11-26). `bosun project list|create|rename|delete|export|import|backup`,
  `token create|list|revoke`, `user role|delete|sessions`, `audit` (with filters and paging), `serve --no-ui`,
  `completions` and `man`. They work on the data directory with no engine running; project commands exit 3 while
  a running Bosun holds the project. Every change writes an audit entry ("via CLI"). Exit codes: 0 ok, 1 failure,
  2 usage, 3 project in use, 4 not found, 5 delete not confirmed. New dependencies: `rpassword`, `clap_complete`,
  `clap_mangen`. Not done: revoking a single session from the CLI.

- **WP-45 Engagement helpers, rest** (`wp-43`, 2026-11-26). `GET /analysis?host=&port=&limit=`: the distinct endpoints and
  parameters of one host across the history, with counts, status codes and example values. Paths fold ids into
  `{n}`, `{uuid}` and `{hex}`, so `/users/1` and `/users/2` are one endpoint. It reads the newest 5,000 requests
  (at most 20,000) and a request body only for methods that can carry one (up to 64 KiB). The counting is
  `bosun_codec::engage::Analyzer` (bounded: 5,000 endpoints and 5,000 parameters, then `truncated`), covered by unit
  tests, the API test and the `engage` fuzz target. The Host analysis panel (History menu: "Analyse this host…") has
  a Playwright test.
- **WP-42 leftovers** (`wp-43`, 2026-11-26). MD5 and SHA-1 (`md-5` and `sha1`, the RustCrypto crates next to the
  existing `sha2`; `cargo deny` passes), gzip, zlib, Brotli and Zstandard compression, in the API and the Decoder panel;
  and `bosun decode [STEPS…] [--file F] [--smart] [--list] [--limit N]`, which runs the same chain offline on stdin or
  a file. Exit code 2 names the failed step. Not done: nothing left of WP-42.

- **Recorder under bursts** (PR #32). The proxy now counts refused connections, and a test pins how the recorder
  behaves under a burst (see the PR for what the 7,000 requests a second burst showed).
- **WP-75 History query language and saved filters** (PR #33, UI in the `wp-43` branch). The grammar is parsed in Rust
  (`GET /flows/query` for chips and errors, `GET /flows?q=`), compiled to SQL with bound parameters only, a 5 second
  deadline, a `history_query` fuzz target, the query bar with completion and recent queries, and saved filters.
  Saved filters live in the project setting `saved_filters`, not in a table (a deviation from the brief's "a
  migration"). Documented in `docs/query-language.md`. Reuse of the bar for Intruder results is in WP-47.
- **WP-43 History, Organizer and "send to"** (`wp-43`). Server-side sorting and paging by any column, a column chooser,
  colour highlights (reserved tags `hl:<colour>`), bulk tag changes (`POST /flows/tags`), "send to" Decoder and
  Comparer from the History menu, and the Organizer (migration v3, `/organizer`, a status and a note per saved
  request). No separate Logger panel: History lists every source (Source column, `source:`), and a second History
  instance needs multi-instance panels. Left: Send to Intruder (with WP-47).
- **WP-77 Export** (`wp-43`). Copy as cURL for POSIX shells and PowerShell, snippets in Python, JavaScript and Go, and a
  HAR 1.2 export of the selection. Cookie and authorization values become `REDACTED` unless "Keep cookies and
  authorization values" is ticked (a per-browser preference, off by default). Golden tests, including hostile values run
  through a real shell. Left: the round trip through HAR import, with WP-60.
- **WP-45 Engagement helpers, first part** (`wp-43`). `bosun_codec::engage` (comments, scripts, links, forms,
  resources, URLs, quoted paths, request parameters, the CSRF page builder; an `engage` fuzz target),
  `GET /flows/{id}/engage`, `GET /flows/{id}/csrf-poc` (an attachment with a sandboxing CSP), the Findings panel and
  History menu items. Analysing a target across the whole history is above.

## Phase 3 so far (on `main`)

- **Web UI upgrade** (PR #25). The `web/` restructure from `docs/ui-ux-upgrade-plan.md`, phases 0 to 5: a dockable
  workspace (own dock engine, saved layouts, browser pop-out windows), a strict type scale and colour tokens in a
  low-glare dark and light theme, a shortcut map, a command registry and palette, context menus, drag and drop,
  multi-select, a client-side filter bar, a shared message viewer, an accessibility audit and a 100,000-row
  performance pass. Partly delivers WP-44 (viewer only), WP-73, WP-80 and the UI half of WP-75; what is left is
  in the roadmap's "UI follow-ups". It also scoped the secret scan allowlist (`.gitleaks.toml`) for the UI's storage-key
  names and shortcut strings, `generic-api-key` rule and `web/src` only.

- **Branding** (PR #22). The app icon, the logo on the sign-in page and in the README, the favicon, `icon.ico` (tauri-build
  needs it on Windows), the startup banner (`bosun serve`, only on a terminal, honours `NO_COLOR`) and
  `scripts/bosun.sh` (build, run, install, container, check). Source art is in `assets/`.
- **Competitive analysis** (PR #22). `docs/competitive-analysis.md` compares Bosun with Burp, Caido, mitmproxy, Proxyman,
  Wireshark, Nmap, sqlmap, Nessus and the DAST tools, and became WP-75 to WP-86 in the roadmap.
- **Secret scan allowlist** (PR #22). `.gitleaks.toml` allows the RFC 6455 sample `Sec-WebSocket-Key` that the WebSocket
  tests use. `gitleaks git` scans every branch in the clone, so one test value on one branch failed every PR.
- **WP-41 Repeater, first slice** (PR #22). Connection reuse (opt-in pooling that keeps the scope gate and DNS pinning),
  HTTP/2 multiplexing with a single-packet batch mode, `/repeater/send` and `/repeater/settings`, the `bosun-client`
  methods, and the Repeater page. What is left is in the roadmap's WP-41 entry.

- **WP-41 finished** (PRs #28, #30, and the CLI PR). Repeater tabs saved in the project, `/repeater/ws`, the page's
  WebSocket mode, and `bosun login`, `bosun status` and `bosun repeater send FILE`.

### WP-40: the raw request engine

**WP-40** `bosun-http`: the raw request engine · Phase 3 · L

- **Why:** Repeater, Intruder, Sequencer and the scanner must send bytes exactly as written, which hyper won't do.
- **Do:**
  - A new crate that sends a raw message over HTTP/1.1 (byte for byte: duplicate headers, bare LF, odd methods,
    no normalisation), HTTP/2 (its own frame writer, so malformed requests are possible) and WebSockets.
  - Every send goes through `Gate::check` and connects to the pinned address (WP-10); bodies are read under the
    memory budget (WP-05); results are recorded as flows with the tool's `FlowSource`.
  - Timings (DNS, connect, TLS, first byte, total), the TLS details and the negotiated protocol are kept with the
    flow.
  - "Update Content-Length" and redirect following are options, not defaults.
- **Done when:** tests against a local test server show malformed requests arrive unchanged, out-of-scope targets
  are refused, and HTTP/2 frames are as written.
- **Done (PR #22):** the `bosun-http` crate: raw HTTP/1.1 (bytes as written), redirects, an upstream proxy, WebSockets
  and an HTTP/2 frame writer, with a fuzz target (`raw_framing`). Everything goes through `Gate::check` and the memory
  budget, and is recorded with its tool's `FlowSource`. The raw engine's `legacy-tls` option stays WP-46.

### WP-42: Decoder and Comparer

**WP-42** Decoder and Comparer · Phase 3 · M

- **Do:**
  - **Decoder:** chains of URL, HTML, Base64/Base64url, hex, gzip/deflate/brotli/zstd, JWT, Unicode escapes and
    hashing, plus "smart decode". Implemented in Rust behind an endpoint, so the CLI and plugins share it, with the
    WP-06 decompression caps.
  - **Comparer:** word-level and byte-level diff of any two messages or texts.
  - Fuzz targets for the decoders.
- **Done when:** unit tests cover each codec, including bombs and invalid input.
- **Done (PR #23 and the UI PR):** the `bosun-codec` crate (URL, HTML, Base64 and Base64url, hex, gzip, deflate, brotli,
  zstd, JWT, Unicode escapes, SHA-256 and SHA-512, smart decode, word and byte diff), the `/decoder/apply`,
  `/decoder/smart` and `/comparer/diff` endpoints, client methods, OpenAPI, tests, the `codec` fuzz target, and the
  Decoder and Comparer panels. The MD5, SHA-1, compression encoders and `bosun decode` that were left are in the track A entry above.

### WP-44: Message editor

**WP-44** Message editor (CodeMirror 6, hex, pretty-print) · Phase 3 · M

- **Do:**
  - CodeMirror 6 for the raw editor, with HTTP syntax highlighting; a hex editor; pretty-printing of JSON, XML and
    HTML as text, never rendered.
  - Check CodeMirror under the strict CSP. If anything is blocked, use `EditorView.cspNonce` with a per-response
    nonce from the server instead of loosening `style-src`. Record the decision in the threat model.
  - Large messages stay responsive (load bodies in pages from WP-12's endpoints).
- **Done when:** a Playwright test edits and sends a message, and the CSP header is unchanged or only gains a nonce.
- **Done:** the editor (`RawEditor`, `HexEditor`, `MessageEditor`) is used by the Repeater and by Intercept's edit
  view. CodeMirror adds its styles as a `<style>` element, which `style-src 'self'` blocks, but inside a shadow root
  it adopts a constructed stylesheet instead, which the policy does not govern. So the editor is mounted in a shadow
  root, and the CSP header is **unchanged** (no nonce, no `unsafe-inline`); the e2e test asserts both. Colours come
  from the existing tokeniser (not a CodeMirror language package), so only `@codemirror/state`, `view` and `commands`
  were added. Window-level shortcuts now read the real event target (`lib/typing.ts`), because inside a shadow root
  `event.target` is the host element: Intercept's single-key shortcuts had fired while typing. **Not done:** paging
  an editable body (the editor holds what the message view has loaded; the hex view is read-only past 256 KiB).

## After Phase 2 (on `main`)

- **CI hardening** (PR #12, #13). The container image smoke test no longer fails on SIGPIPE (it captures
  `docker logs` before matching). The macOS test job is paused because GitHub's macOS runners queue or cancel
  often; Windows and Linux run on every pull request. Re-enabling it is on the roadmap's Housekeeping list.
- **HTTP/2 version swap** (PR #14). Found by the `http_messages` fuzz target. The parser rewrote `HTTP/2` anywhere in
  the request line, so a target containing that text did not survive parse, serialise, parse. Only the last word of
  the line counts now, with a regression test.
- **E2E intercept race** (PR #15). The intercept tests now wait for the server to save the setting before sending
  traffic (`setIntercept` in `e2e/tests/ui.spec.ts`).
- **Dependabot** (PR #6 to #10). The three CodeQL actions (4.39.4), the e2e npm group and tokio-tungstenite 0.30.

## Phase 2: foundation (PR #11, merged 2026-11-23)

The plan, as written:

> **Phase 2: foundation.**
> - Track A, engine: WP-10, WP-35, WP-11, WP-12, WP-17.
> - Track B, platform: WP-13, then WP-14; WP-15; WP-16; WP-37.
> - M2 (Phase 3, track A) may start once **WP-10, WP-12 and WP-35** are done, without waiting for the rest.
> - Gate: OpenAPI spec committed with the drift check; embedded mode and login tickets work; projects API; footprint
>   budgets in CI; security review 2.

| WP | Title |
|---|---|
| WP-10 | Scope gate with address pinning (blocks M2) |
| WP-11 | Storage concurrency |
| WP-12 | Flow API v2 and non-blocking handlers (blocks M2) |
| WP-13 | OpenAPI contract and generated clients |
| WP-14 | The `bosun-client` crate |
| WP-15 | Embedded engine mode and login tickets |
| WP-16 | Projects API and UI |
| WP-17 | Event stream resume |
| WP-35 | Schema migrations framework (blocks M2) |
| WP-37 | Footprint budgets in CI |

### WP-10 Scope gate with address pinning (blocks M2) · Phase 2 · M

- **Why:** `bosun-scope` checks host *names* only. Once Repeater, Intruder or the scanner send traffic, a scoped
  name that resolves to an internal address (DNS rebinding, `169.254.169.254`, the host's own networks) turns
  Bosun into an SSRF tool. That matters most in container mode.
- **Do:**
  - `Gate::check` resolves the name and returns a **pinned** target: the addresses tools must connect to. Tools
    never resolve again.
  - Refuse loopback, link-local, cloud-metadata, unspecified and (in container/server mode) the host's own
    networks, unless an include rule names that address or network explicitly.
  - Add an `allow_private` switch per scope rule.
  - A per-host rate limit and the stop switch live in the same gate.
  - Document it in the threat model.
- **Done when:** tests show that a name resolving to `127.0.0.1` or `169.254.169.254` is refused, an explicit IP
  rule allows it, and the pinned address is what the connector uses.
- **Done (Phase 2).** `Gate::check` resolves the name (blocking: call from `spawn_blocking`) and returns `Pinned`
  with the addresses to connect to. Refused: loopback, link-local (includes the metadata addresses), unspecified and
  multicast, IPv4-mapped forms, the host's own networks (`set_protected_networks`), and any name with one such answer
  among several. An include rule opens them with `allow_private` (an "Allow local" column in the scope editor) or by
  naming the IP literally. The Repeater's out-of-scope policy does not lift this. The per-host rate limit is
  `set_rate_limit`. Still to do: WP-23 fills `set_protected_networks` from the server's interfaces and exposes
  the rate limit in the config; WP-40 connects to `Pinned::addrs`.

### WP-11 Storage concurrency · Phase 2 · M

- **Why:** one `Mutex<Connection>` per database means history reads and the recorder block each other, and
  `put_blob` hashes and compresses up to 64 MiB *inside* the transaction.
- **Do:**
  - One writer connection, plus a small pool of read-only connections (WAL allows concurrent readers). Reads use
    the pool.
  - Hash and compress bodies on the recorder thread before taking the writer.
  - The same split for `AppDb`.
- **Done when:** a benchmark or test shows `list_flows` latency stays flat while the recorder writes large batches.
- **Done (Phase 2).** `Project` and `AppDb` have one writer and read-only connections opened on demand (up to four
  kept idle); hashing, compression and indexing happen before the writer is taken, and blobs are inserted with
  `INSERT OR IGNORE`. A test holds the writer inside an open transaction and shows reads still answer. Not done: a
  timing benchmark (WP-27 owns the benchmarks), and in-memory databases (tests) still share one connection.

### WP-12 Flow API v2 and non-blocking handlers · Phase 2 · M

- **Why:** `GET /flows/{id}` returns the request, response, both originals and the decoded body as base64 in one
  JSON document (up to about 200 MB). Several handlers, and every audit write, call SQLite on async worker threads.
- **Do:**
  - `GET /flows/{id}` returns metadata, header blocks and body sizes only.
  - New body endpoints serve raw bytes as `application/octet-stream` with `Range` support:
    `/flows/{id}/request/body`, `/response/body`, `/original-request/body`, `/original-response/body`, and
    `/response/body?decoded=1`.
  - Update the UI's MessageView to fetch bodies lazily and show large ones in pages.
  - Move every SQLite call in handlers, `Caller::audit`, `setup` and `login` into `spawn_blocking`.
- **Done when:** a 50 MB response can be viewed without the API allocating more than the requested range; there is
  no direct SQLite call left in async code.
- **Done (Phase 2).** `GET /flows/{id}` is the summary, each message's header block and the sizes.
  `/flows/{id}/{request|response|original-request|original-response}/body` streams raw bytes with a single `Range`
  (`bytes=a-b`, `a-`, `-n`), as an attachment; `?decoded=1` undoes the content-encoding as a stream, capped at
  32 MiB (a decoded range is buffered, at most 8 MiB). Reads use SQLite's incremental blob interface and a streaming
  zstd decoder, so memory use is a few 64 KiB chunks. The UI loads 256 KiB pages with "Load more" and a download
  link. Every SQLite call in handlers, `Caller::audit`, setup, login and SSO runs on a blocking thread
  (`AppState::with_app`, `AppState::audit`); only start-up code still calls the stores directly. There is no
  automated peak-memory check: `unsafe` is forbidden, so a counting allocator is not an option.

### WP-13 OpenAPI contract and generated clients · Phase 2 · M

- **Why:** four front ends (web, WinUI, CLI, TUI) can't share hand-written types. `web/src/lib/types.ts` already
  duplicates the Rust types.
- **Do:**
  - Annotate the API with `utoipa` and write `docs/openapi.json` from a test or a `cargo xtask`.
  - CI fails when the committed spec drifts from the code.
  - Generate the TypeScript types for `web/` from it (replacing `types.ts`). Document how the C# client for WinUI
    is generated (NSwag or Kiota).
  - Version rules: additive changes only within `/api/v1`.
- **Done when:** the UI builds against generated types, and the drift check fails on an undocumented change.
- **Done (Phase 2).** The description lives in `crates/bosun-api/src/openapi.rs` (operations and response shapes
  in one place; the schemas derive from the real types) and is committed as `docs/openapi.json`. A test fails when
  they differ (`BLESS=1 cargo test -p bosun-api --test api openapi` rewrites it) and another calls every documented
  route on the real router; a third reads the router's source and fails when a served route is missing from the
  description. `npm run gen:api` writes `web/src/lib/api-types.ts`; CI fails if it is stale. Gap: `types.ts` is
  still partly hand-written: the event type and the project types come from (or are checked against) the generated
  ones, and checks fail the build when the shared shapes disagree, but the other interfaces are still written out
  (the generated ones use `i64` aliases and optional fields that would touch most pages). The description now says
  base64 string (not `number[]`) for the byte fields (`raw`, `head`, `payload`), as they are on the wire.
- **Replaces:** the `utoipa` part of "A docs site" under Release.

### WP-14 The `bosun-client` crate · Phase 2 · M

- **Why:** the CLI, the TUI and the integration tests all need a typed Rust client for the API.
- **Do:**
  - A new crate (reqwest with rustls) with token auth and typed methods for every endpoint.
  - A streaming events subscription with resume (WP-17).
  - Errors that map API messages and status codes.
  - Port `crates/bosun-api/tests/api.rs` to it where it makes the tests clearer.
- **Done when:** the crate covers the whole OpenAPI surface and is used by at least the API tests.
- **Done (Phase 2).** `crates/bosun-client`: typed methods for every operation, cookie or bearer auth (CSRF header
  sent for cookie sessions), range reads of bodies, and `EventStream` with resume (`?since&epoch`), `reload`
  handling and `reconnect()`; extra CA certificates for a TLS engine. Tests in `crates/bosun-api/tests/client.rs`
  run it against a real engine, and one fails when an operation exists without a client method. Not done: retries
  with backoff for plain requests (callers decide), and a blocking wrapper.

### WP-15 Embedded engine mode and login tickets · Phase 2 · M

- **Why:** every desktop shell (WinUI 3 on Windows, Tauri elsewhere) should run the engine as a **child process**.
  That keeps `unsafe` and a C interface out of the engine and isolates crashes. The desktop app also shouldn't ask
  for a password on every launch.
- **Do:**
  - `bosun serve --embedded`:
    - loopback listeners on random ports (or the configured ones);
    - prints one JSON line to stdout with `api_url`, `proxy_addr`, `ca_spki` and `login_ticket`, then logs to
      stderr only;
    - exits when stdin closes (parent gone);
    - on Windows also honours a parent-supplied Job Object.
  - Login tickets: a single-use, 60-second token, created only for the embedded parent.
    `POST /api/v1/auth/ticket` exchanges it for a session cookie, and the exchange is audited.
- **Done when:** an integration test starts `bosun serve --embedded`, reads the handshake, exchanges the ticket,
  rejects a second exchange, and sees the process exit when stdin is closed.
- **Replaces:** M1 "One-time login ticket for the desktop app".
- **Decision for the owner:** whether the desktop app has its own local admin account created silently, or asks
  for a password once and then uses tickets.
- **Done (Phase 2).** `bosun serve --embedded`: loopback only, random ports unless given, one JSON line on stdout
  (`api_url`, `proxy_addr`, `ca_spki`, `login_ticket`, `version`), logs on stderr, exits when stdin closes.
  `POST /auth/ticket` (single use, 60 s, constant-time compare, loopback peers only, rate limited, audited) makes
  the first local admin (`desktop`) if there are no users and returns a session. Tests: `crates/bosun/tests/embedded.rs`
  starts the real binary (handshake, ticket, parent-exit shutdown). Not done: the desktop shells themselves
  (WP-18, WP-19), which start it this way.

### WP-16 Projects API and UI · Phase 2 · L

- **Why:** an engine opens one project, chosen at start-up. The desktop and server modes need to manage projects
  at run time.
- **Do:**
  - Endpoints to list, create, open (switch), close, rename, delete, export and import projects. Switching swaps
    the recorder, scope, rules and intercept settings atomically.
  - Import copies the rows into a newly created schema, never opening a foreign file in place (uses WP-06's
    checks).
  - Project-level settings, a recent-projects list, and online backup through SQLite's backup API
    (`bosun project backup`).
  - UI: a project switcher and dialogs.
  - Audit every project operation.
- **Done when:** API tests cover the switch, an import of a hostile file (refused cleanly) and an export/import
  round trip.
- **Replaces:** M1 "Projects in the UI".
- **Done (Phase 2).** `/projects` (list, create, open, close, rename, delete, export, backup, import), all admin
  except listing, all audited; names map to files in the projects folder and nowhere else. Switching opens the new
  project first, then swaps recorder, scope, rules and intercept settings together under a lock that setting saves
  also take, drops held intercept messages, starts interception off, starts a new event epoch and sends
  `project_switched`. Import never opens the upload as a project: it is checked, rebuilt with `VACUUM INTO` into a
  new file and only then named (fuzz target `import_project`). The UI has a Projects page (create, open, close,
  rename, delete, export, back up, import) and shows the open project in the header; pages remount on a switch.
  Tests: `crates/bosun-api/tests/projects.rs`, `crates/bosun-store/tests/transfer.rs`, the e2e test. Gaps: the
  "recent" list is names only and only shown in the API; a project opened by path (`--project /x.bosun`) is shown but
  cannot be managed; imports are limited to 2 GiB and take a copy in the projects folder first (disk twice
  over until it finishes).

### WP-17 Event stream resume · Phase 2 · S

- **Why:** a client that falls behind gets `lagged` and has to reload everything.
- **Do:**
  - Give each event a sequence number and keep a ring buffer of recent events.
  - `/events?since=N` replays from the buffer, or says "reload" when N is too old.
  - The UI reconnects with `since`.
- **Done when:** a test disconnects, generates events and reconnects without losing any.
- **Done (Phase 2).** `EventBus` (in `bosun-proxy`) numbers every event from 1 and keeps the last N (4096 in the
  engine) in a ring. A new connection gets `{"type":"hello","epoch","seq"}`; reconnecting with
  `?since=N&epoch=E` replays what was missed, or sends `{"type":"reload"}` when N is too old, comes from another
  engine run, or the client lagged past the ring. The recorder now announces flows even when nobody is
  listening, so a client that was away finds them in the ring. The UI keeps the last number and reloads its data
  on `reload`. A project switch starts a new epoch, so positions from before it are answered with `reload` too.

### WP-35 Schema migrations framework · Phase 2 · S

- **Why:** the store only knows `user_version = 1`. M2 adds tables (Organizer, Repeater tabs, Logger), and every
  later milestone adds more, so migrations must exist before M2.
- **Do:**
  - An ordered list of migrations per database (project and `app.db`), each run in a transaction that also sets
    `user_version`.
  - Refuse files newer than the binary (this already happens), and back up the file before migrating.
  - The schema check from WP-06 validates against the result of running all migrations.
  - A test helper that builds a database at any version, for migration tests.
- **Done when:** a test migrates a v1 file through a dummy v2 migration, and a failing migration leaves the file
  untouched.
- **Done (Phase 2).** `bosun_store::migrate` runs an ordered list per database, each step in a transaction that
  records `user_version`, copies the file to `<file>.pre-v<N>.bak` first, and refuses newer files. A step marked
  `rebuild` runs with reference checks off and `foreign_key_check` before the commit. The project's schema check
  compares against the migrations up to the file's own version. Tests build a database at any earlier version
  (`MIGRATIONS[..n]`). Project v2 (blobs get a rowid) is the first real migration.

### WP-37 Footprint budgets in CI · Phase 2 · S

- **Do:**
  - Measure idle RSS of `bosun serve` (budget: under 50 MB) and the image size, on every pull request.
  - Fail on regressions over a threshold; record the numbers in a CI summary.
  - Leave hooks for the throughput and latency benchmarks that WP-27 and WP-28 add.
- **Done when:** CI fails when idle RSS goes over budget.
- **Done (Phase 2).** `footprint-budgets.json` holds a budget and a baseline per metric; `scripts/footprint.py`
  measures idle RSS of a release `bosun serve` (`idle`) and image size (`image`), or takes any `name=value`
  (`check`), fails when over budget or more than `regression_pct` (15) over the baseline, and writes a table to the
  run summary. CI has a `footprint` job and an image-size step. Measured: 16 MB idle (budget 50), 40 MB image
  (budget 60). The benchmarks of WP-27 and WP-28 report through `check` once they have a budget entry. Raise a
  baseline in the pull request that justifies it. The first CI numbers on GitHub's runners may differ a little
  from these local ones; adjust the baselines from the first run if so.

## Phase 1: harden what exists (PR #5, merged 2026-11-23)

The plan, as written:

> **Phase 1: harden what exists.** WP-01 to WP-09, WP-36, and the README correction from WP-31.
> - Start WP-36 (the test harness) first or alongside, so each fix lands with a test. WP-01 and WP-02 are quick
>   wins; then WP-03 to WP-08; WP-09 once Linux CI is green.
> - Gate: every review finding in WP-01 to WP-09 fixed with a regression test; CI on Linux, Windows and macOS; security
>   review 1.

| WP | Title |
|---|---|
| WP-01 | Clean environment for child processes |
| WP-02 | Pass-through tunnels through the connector |
| WP-03 | Sign-in hardening and trusted proxies |
| WP-04 | Connection limits and timeouts |
| WP-05 | A global memory budget |
| WP-06 | Untrusted project files and the project lock |
| WP-07 | Session and token lifecycle |
| WP-08 | UI TLS without the interception CA |
| WP-09 | CI on Windows and macOS |
| WP-36 | Test harness: Playwright, property tests, first fuzz targets |

### WP-01 Clean environment for child processes · Phase 1 · S

- **Why:** `BrowserLauncher::launch` (`crates/bosun-api/src/browser.rs`) starts Chromium with Bosun's whole
  environment. When `BOSUN_DATA_KEY` is set, the browser that loads hostile pages holds the key that unseals the CA
  private key.
- **Do:**
  - Start the browser with a cleared environment plus an allowlist: `PATH`, `HOME`, `USERPROFILE`, `LOCALAPPDATA`,
    `APPDATA`, `TEMP`/`TMP`, `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_*`, `DBUS_SESSION_BUS_ADDRESS`, `LANG`/`LC_*`,
    `SystemRoot` (Windows).
  - Add one helper for spawning child processes, so later ones (crawler browsers, plugins) get the same rule.
  - Note it in the threat model under "Information disclosure".
- **Done when:** a unit test checks that the command's environment never contains `BOSUN_DATA_KEY` or
  `BOSUN_DATA_KEY_FILE`, and that the allowlisted variables survive.

### WP-02 Pass-through tunnels through the connector · Phase 1 · S

- **Why:** `passthrough_tunnel` (`crates/bosun-proxy/src/server.rs`) calls `TcpStream::connect` directly. That
  skips the loop guard, the refusal of Bosun's own listeners and **the upstream proxy**. Users who chain through
  SOCKS or Tor leak their real address for pass-through hosts.
- **Do:**
  - Open pass-through connections through `Connector`, plain TCP with no TLS. Factor out a `connect_tcp` that
    returns a registered stream.
  - Remove the "connect directly in this version" comment.
- **Done when:** tests show that a pass-through CONNECT goes through a configured SOCKS5 upstream (use a test SOCKS
  server); that a pass-through to the API address is refused; and that the outbound socket is registered with the
  loop guard.

### WP-03 Sign-in hardening and trusted proxies · Phase 1 · M

- **Why:** `crates/bosun-api/src/auth.rs`:
  - Anyone can make the server run argon2 (about 19 MiB and tens of milliseconds each) with unlimited concurrency,
    and failures are counted only *after* hashing, so a burst of parallel sign-ins exhausts CPU and memory.
  - Ten failures lock a username for 15 minutes, so anyone can lock out `admin`.
  - Behind a reverse proxy every client has the proxy's address, so per-address limits and audit addresses are
    wrong.
- **Do:**
  - A semaphore caps concurrent password hashing (default 2, configurable). Requests that can't get a slot quickly
    get 429.
  - Count the attempt before hashing.
  - Replace the hard lock with increasing delays per (address, username) pair, plus a per-address cap. Keep the
    timing equal for unknown users.
  - Add `api.trusted_proxies` (a list of networks). Only when the peer is in that list, take the client address
    from `X-Forwarded-For` (rightmost untrusted entry) and the scheme from `X-Forwarded-Proto`. Use that address
    for rate limits, `Caller.remote` and audit entries.
  - Apply the same cap to `/setup` and to `change_password`.
- **Done when:** tests show that:
  - 50 parallel wrong sign-ins never run more than N hashes at once;
  - another address can still sign in while one address is being throttled;
  - forwarded headers are ignored from untrusted peers and honoured from trusted ones.
- **Decision for the owner:** the default delay schedule.

### WP-04 Connection limits and timeouts · Phase 1 · M

- **Why:** the API server (`crates/bosun-api/src/lib.rs`, `serve`) and intercepted TLS connections
  (`server.rs`, `mitm`) use `hyper_util` auto builders with no timer, so the header-read timeout doesn't apply.
  Neither listener caps connections, which leaves both open to slowloris and file-handle exhaustion.
- **Do:**
  - Set `TokioTimer`, a header-read timeout and idle timeouts on every server builder.
  - HTTP/2: set max concurrent streams, keep-alive pings and a max header list size.
  - Cap concurrent connections per listener with a semaphore, and log refusals at a rate-limited level.
  - Add `proxy.max_connections` and `api.max_connections` to the config, with documented defaults.
- **Done when:** a test that opens a connection and sends headers one byte at a time gets disconnected on both
  listeners; a test going over the connection cap is refused while existing connections keep working.

### WP-05 A global memory budget · Phase 1 · M

- **Why:** nothing bounds total memory:
  - every request body is buffered up to 64 MiB, with unlimited concurrency;
  - the recorder channel (`crates/bosun-proxy/src/recorder.rs`) is unbounded;
  - the intercept queue (`intercept.rs`) has no size cap and no timeout, and each held item can be 64 MiB.
  
  With the example `mem_limit: 512m`, a handful of large requests can kill the process.
- **Do:**
  - A byte-counting budget shared by the proxy, the recorder and the intercept queue. Request bodies, buffered
    responses and queued records reserve bytes before allocating.
  - Default budget: a fraction of the cgroup `memory.max` when there is one, otherwise a fixed value. Add a config
    key.
  - Bounded recorder queue. When it is full, record metadata only and mark the body as dropped. Never block the
    proxy, and keep a counter that `/proxy` reports.
  - Intercept queue: a cap on item count and total bytes, plus optional `intercept.timeout_secs` (forward
    unedited when it expires). Refusals are visible in the UI.
- **Done when:**
  - a test sends many concurrent large bodies and stays under the budget, with clean 503 or 413 responses;
  - a test with a stalled recorder shows proxying continues and the drop counter rises;
  - a test shows the intercept cap.
- **Decision for the owner:** what to do when the recorder queue is full (metadata only, as above, or drop the
  oldest).

### WP-06 Untrusted project files and the project lock · Phase 1 · M

- **Why:**
  - `get_blob` and WebSocket payloads in `crates/bosun-store/src/project.rs` use an unbounded `zstd::decode_all`, so
    a hostile `.bosun` file can exhaust memory. The threat model wrongly says stored bodies are bounded.
  - SQLite opens project files with default (trusting) settings.
  - Two processes can open one project; the in-memory flow-id counter then collides and failed batches are lost.
- **Do:**
  - Bounded decompression (stored `size` checked against a cap, decoder read through `take`). Treat a mismatch as
    corruption.
  - On open: `PRAGMA trusted_schema=OFF`, `cell_size_check=ON`, `SQLITE_DBCONFIG_DEFENSIVE`. Check that the schema
    (tables, columns, triggers, views) matches what this version created exactly; refuse files with extra triggers
    or views.
  - An exclusive lock file per project (`<project>.lock`, using an advisory-lock crate), with a clear error naming
    the other process.
  - Write failures in the recorder: retry once, then emit an event and count it instead of only logging.
  - Fix the threat-model text.
- **Done when:** tests cover a zstd bomb in `blobs`, a project with an extra trigger, a second `Project::open` on a
  locked file, and a forced write error.

### WP-07 Session and token lifecycle · Phase 1 · M

- **Why** (`crates/bosun-store/src/app.rs`, `crates/bosun-api/src/handlers.rs`):
  - A password change ends sessions but not API tokens, so a stolen password can be turned into a token that
    survives the reset.
  - Tokens have no expiry or scope.
  - Sessions slide forever, with a database write on every request.
  - There is no way to change roles or list and revoke sessions.
  - Intercept edits and forward-all aren't audited.
- **Do:**
  - Revoke a user's tokens on password change (always, or by a choice in the request).
  - Tokens get an optional expiry and a scope (`read` or `full`). `read` tokens can only make GET requests.
    `last_used_ms` is updated, throttled.
  - Sessions get an absolute maximum lifetime (config, default 7 days) next to the idle timeout. Only extend expiry
    when it has moved by more than a minute.
  - Admin endpoints: change a role (never demote the last admin), list and revoke a user's sessions and tokens. Add
    these to the Settings UI.
  - Audit `intercept.forward_edited`, `intercept.drop`, `intercept.forward_all` and intercept settings changes.
- **Done when:** API tests cover each rule above, including "a token made before a password change no longer
  works" and "a read token gets 403 on PUT".

### WP-08 UI TLS without the interception CA · Phase 1 · S

- **Why:** `api.tls` serves the UI with a certificate from the interception CA, which pushes users to trust that CA
  in their everyday browser. The threat model says never to do that.
- **Do:**
  - Add `api.tls_cert` and `api.tls_key` (PEM files, reloaded on SIGHUP or on change).
  - When `api.tls` is on without them, use a separate self-signed UI certificate kept in the data directory. Its
    key is sealed like the CA key. It is not a CA and can't sign anything else.
  - Document the reverse-proxy setup as the recommended one.
  - `doctor` warns when the UI is served on a non-loopback address without TLS.
- **Done when:** a test checks that the UI certificate's issuer is not the interception CA, and that configured
  certificate files are served.

### WP-09 CI on Windows and macOS · Phase 1 · S

- **Why:** the engine must run on all three operating systems, but CI tests Linux only, and there are `cfg(unix)`
  code paths (permissions, signals).
- **Do:**
  - Run the `rust` job on `windows-latest` and `macos-latest` too (tests only; fmt and clippy can stay on Linux).
  - Fix what fails: path handling, the permission checks (make `check_private` and `private_dir` meaningful on
    Windows or say why not), and Ctrl-Break/console-close handling in `shutdown_signal`.
  - Add the Windows per-user Chrome path to the browser search list.
- **Done when:** all three operating systems pass on a pull request.
- **Depends on:** CI green on Linux (see Housekeeping).

### WP-36 Test harness: Playwright, property tests, first fuzz targets · Phase 1 · M

- **Why:** the hardening and rework in Phases 1 and 2 touch the UI and the parsers. They need tests that catch
  regressions, and the WinUI and Tauri apps show the same UI.
- **Do:**
  - Playwright end-to-end tests against `bosun serve` with a temporary data directory: setup, sign-in, history
    live updates, intercept edit and forward, scope editing. Include **a test that the render view cannot run
    script** (a response with inline script and an `onerror` handler that would call back to the test).
  - Property tests (`proptest`) for scope matching and for raw message parse and serialise round trips.
  - `cargo-fuzz` targets: the HTTP parser, the WebSocket frame parser, the decoders and decompression, and the
    scope rule compiler. Run each for a short time in CI, and longer in the weekly scheduled run.
- **Done when:** the three kinds of test run in CI, and a deliberately broken render sandbox fails the Playwright
  test.

## Phase 0: ready the repository (done before Phase 1)

The plan, as written:

> **Phase 0: ready the repository.** WP-34.
> - Owner: approve the commit and push; confirm the repository visibility.
> - Gate: CI green on Linux; branch protection and required checks on.

| WP | Title |
|---|---|
| WP-34 | Repository and CI ready |

### WP-34 Repository and CI ready · Phase 0 · M

- **Why:** nothing else can merge safely until CI is green and `main` is protected.
- **Do:**
  - Ask the owner, then commit and push the pending changes (the Apache-2.0 switch, the hosted-runner workflows,
    the README, roadmap and Cargo edits).
  - Confirm the repository visibility with `gh repo view`, and that no `RUNNER` variable is set.
  - Re-run CI on GitHub-hosted runners:
    - Read the **SAST + SCA** failure (gitleaks or Trivy fs; suspects are test keys under `target/` or in test
      fixtures). Fix it, or add a narrow, commented allowlist entry.
    - Run the **Container image** and **Desktop shell** jobs for the first time and fix what they find.
  - Review the Dependabot PRs (TypeScript 7, Node 26, `actions/setup-go` 7.1.0).
  - Turn on branch protection with the required checks.
- **Done when:** every CI job passes on `main`; branch protection requires them.
- **Status (2026-11-23):** done. CodeQL skips `tests/`, `e2e/` and `fuzz/` (`.github/codeql/codeql-config.yml`): test fixtures hold throw-away passwords that its hard-coded-key query reports as critical. The repo is public; CI is green on `main`; branch protection requires the six
  CI jobs (add `e2e` and the `fuzz` matrix to the required list once they have passed on a pull request).
  - Code scanning: the custom CodeQL workflow works now that the default setup is off (re-run on `main` passed).
    Its nine first findings were false positives or by design and are dismissed with a comment each (zeroed
    buffers filled by the RNG, conditional `Secure` cookies, `http://` in tests, a CLI that prints the username).
  - `glib` alert: dismissed as not used. It is only Tauri's Linux GTK 0.18 dependency; Bosun makes no GVariant
    calls. Revisit when Tauri moves to a newer GTK stack, or when WP-15 replaces the shell.
  - Dependabot PRs, taken onto the phase branch so they are verified once, not four times: #2 (`setup-go` 7.1.0)
    and #1 (Node 26: the Docker web stage builds; `setup-node` moved to 26 to match) are applied. #4 (cargo group)
    is applied in full, with `rand` 0.10, `argon2` 0.6 and `chacha20poly1305` 0.11 migrated and two
    known-answer tests (an old sealed blob still opens, an old password hash still verifies). #3 (TypeScript 7)
    is **not** applied: `svelte-check` cannot load it, so Dependabot now ignores TypeScript majors. The four
    Dependabot PRs close themselves when the phase PR merges; close #3 by hand.
- **Owner tasks:** approving the push; the visibility setting.

## Baseline: M0 foundations and M1 proxy

Delivered before the phase plan, as checked off in the milestone lists.

### M0 Foundations

- [x] Cargo workspace (edition 2024, resolver 3, pinned toolchain), `unsafe` forbidden, clippy lints
- [x] Licence (Apache-2.0, changed from PolyForm Noncommercial) and `NOTICE`
- [x] `SECURITY.md`, `docs/threat-model.md`, `docs/architecture.md`, `CLAUDE.md`
- [x] `bosun-model`: flow and target types, lenient raw HTTP parsing
- [x] `bosun-store`: project files (SQLite WAL, zstd content-addressed bodies, FTS5 trigram search) and the account
  database (users, sessions, API tokens, append-only audit log)
- [x] `bosun-api`: axum API with Host/Origin/Sec-Fetch checks, CSRF, roles, rate-limited sign-in, one-time setup
  code, the event stream, the embedded UI
- [x] Svelte 5 web UI shell, built under a strict CSP
- [x] Tauri 2 desktop shell (written; first compile happens in CI)
- [x] `bosun doctor`
- [x] CI: fmt, clippy, tests, UI check/build/audit, cargo-deny, gitleaks, Trivy (fs and image), CodeQL, Dependabot

### M1 Proxy

- [x] Per-install CA with sealed key, leaf certificate cache, SPKI hash
- [x] MITM proxy: HTTP/1.1, HTTP/2 (ALPN), WebSockets, CONNECT, TLS pass-through list, invisible mode
- [x] Upstream HTTP and SOCKS5 proxies; optional upstream TLS verification
- [x] Not an open proxy (loopback default, auth or allowlist otherwise); loop guard against proxying into itself
- [x] Intercept requests/responses (edit, forward, drop, forward all, in-scope only)
- [x] Match and replace (first line, headers, body; literal or regex)
- [x] HTTP history: search, filters, virtualised list, raw/headers/hex/render views, decoded bodies, originals
  of edited messages, notes
- [x] WebSocket message history
- [x] Site map and scope editor
- [x] "Open browser": a system Chromium with its own profile and the CA pinned by SPKI
- [x] CLI: `serve`, `doctor`, `ca`, `user`, `example-config`
- [x] Container image (distroless, nonroot) and compose example
- [x] **Run the image and desktop CI jobs for the first time, and fix what they find** (neither could be built in
  the dev environment) → **WP-34**
- [x] One-time login ticket for the desktop app, so it doesn't ask for a password on every launch: **WP-15**
- [x] Projects in the UI: create, switch, export and import `.bosun` files; project-level settings: **WP-16**

## Quality, release and housekeeping items

- [x] Licence decided: Apache-2.0 (was PolyForm Noncommercial, which barred paid client work).
- [x] Footprint budgets in CI: idle RSS under 50 MB and the image size, checked on every pull request (**WP-37**)
- [x] Playwright end-to-end tests of the UI against `bosun serve`, including a test that the render view
  cannot run script → **WP-36**
- [x] Property tests for scope matching and for raw message round-trips → **WP-36**
- [x] Create the GitHub repository (MacLeodTech/Bosun); public, CI on GitHub-hosted runners only
- [x] Confirm visibility really is public (the last check said PRIVATE) and the repo has no `RUNNER` variable → **WP-34**
- [x] Commit the Apache-2.0 switch and the hosted-runner workflows → **WP-34**
- [x] Get CI green: SAST + SCA, Container image and Desktop shell have not passed yet → **WP-34**
- [x] Set up branch protection and required checks once CI is green → **WP-34**
- [x] Review the Dependabot PRs: TypeScript 7 is not applied (`svelte-check` cannot load it), the rest are merged → **WP-34**

### Scanner checks, `bosun scan` and Map rules (branch `wp-43`, 2026-11-26)

- **WP-55 (part):** ten new active checks (boolean and time SQLi, stored XSS (destructive, opt-in), SSTI, command
  injection, path traversal, open redirect, CRLF, CORS, Host header), each with a testbed target and a safe twin.
  `scan_checks` reports `destructive`.
- **WP-57 (part):** `bosun scan URL` with import, in-process or remote engine, `--fail-on` exit codes, SARIF and JSON
  output, `scan_started/progress/done` events, and `docs/ci.md` recipes.
- **WP-76:** Map Local (inside a chosen directory, no traversal or symlink escape), Map Remote (through `Gate::check`)
  and throttle rules; `GET/PUT /map-rules`, audited; a Match & replace panel form. Saving Map Local rules needs admin.
