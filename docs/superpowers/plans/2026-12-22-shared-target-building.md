# Shared Target Building (one scan job, slice 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The engine builds scan targets from a crawl or from history requests, so the web UI and `bosun scan` test the same things.

**Architecture:** Target building and grouping move from the CLI (`crates/bosun/src/{scan_cmd,shapes}.rs`) into `crates/bosun-api/src/{targets,shapes}.rs`. `POST /scan/scans` and schedules accept `from_crawl` or `from_flows` instead of `targets`; the engine resolves them into targets before the request is queued, so the queue and the scanner are unchanged.

**Tech Stack:** Rust 2024, axum, serde, utoipa; Svelte 5 + TypeScript; Playwright.

**Spec:** `docs/superpowers/specs/2026-12-22-one-scan-job-design.md` (slice 1). Slice 2 (the site job) gets its own plan after this lands.

## Global Constraints

- Starts only after PR #125 is on `main`. Branch `scan-target-building` from `main`. Never push or open a PR until the owner confirms.
- `caller.require(Role::Tester)` on every handler that starts work; outbound requests only through `bosun_scope::Gate::check`; an audit entry per scan start and schedule change.
- No new dependency. No `unsafe`. No change to how any check judges an answer.
- UI: no inline `<script>`, `style=` or `style:`; no `{@html}` with target content.
- Request-supplied `targets`: 1 to 2000, as today. Built targets: at most 50 000.
- Every fix has a test that fails without it.
- Before claiming done: `scripts/preflight.sh --full`.

## Review Focus

- A `from_crawl` id that is unknown, still running or failed: 404, 409, 409 with the crawl's error; never an empty scan (Task 4).
- A History request with a binary body, or bytes that do not parse: counted as unusable and reported, not sent altered (Task 3).
- Every chosen request outside the scope: 400 that says so, not a scan that finds nothing (Task 4).
- A form field name holding a quote, CR or LF, taken from the target's HTML: cannot break out of the multipart part header (Task 2).
- A crawl with more than 2000 targets: one scan, none dropped (Task 4).

---

### Task 1: Move grouping into the engine

**Files:**
- Create: `crates/bosun-api/src/shapes.rs` (from `crates/bosun/src/shapes.rs`, which is deleted)
- Modify: `crates/bosun-api/src/lib.rs` (`pub mod shapes;`), `crates/bosun-api/src/scan.rs` (`ScanTarget`), `crates/bosun/src/main.rs` (drop `mod shapes;`), `crates/bosun/src/scan_cmd.rs`

**Interfaces:**
- Produces: `ScanTarget: Clone`; `pub fn shapes::group(targets: Vec<ScanTarget>, samples: usize) -> (Vec<ScanTarget>, shapes::Summary)`; `Summary { seen: usize, shapes: usize, kept: usize, largest: Vec<(String, usize)> }`, deriving `Serialize, Deserialize, ToSchema, Debug, Default, PartialEq, Eq`.
- Until Task 5 the CLI converts its `Value` targets with `serde_json::from_value::<ScanTarget>` and back around the call.

- [ ] **Step 1:** Move the file and its tests. Change the test helper to `fn get(u: &str) -> ScanTarget` and keep every assertion as it is.
- [ ] **Step 2:** Add the test `a_json_content_type_with_a_charset_still_groups_by_body_keys`: two POSTs to `http://s.test/a` with content type `application/json; charset=utf-8`, bodies `{"a":1}` and `{"b":1}`; `group(..., 1).1.shapes == 2`.
- [ ] **Step 3:** Run `cargo test -p bosun-api shapes`. Expected: the new test FAILS (1 shape), the rest pass.
- [ ] **Step 4:** In `body_names`, match JSON by `starts_with("application/json")`.
- [ ] **Step 5:** Run `cargo test -p bosun-api shapes && cargo test -p bosun`. Expected: PASS.
- [ ] **Step 6:** Commit: `Engine: move crawl-target grouping out of the CLI`.

### Task 2: Build targets from a crawl report

**Files:**
- Create: `crates/bosun-api/src/targets.rs`
- Modify: `crates/bosun-api/src/lib.rs` (`pub mod targets;`)

**Interfaces:**
- Produces: `pub fn from_request(method: &str, url: &str, headers: &[(String, String)], body: Option<String>, fields: &[(String, String)]) -> ScanTarget`. A `Content-Type` header moves to `content_type` with its **full** value (parameters such as `boundary=` kept); `Content-Length` is dropped; other headers become `Name: value`.
- Produces: `pub fn from_crawl(report: &bosun_crawl::Report, post_forms: bool) -> Vec<ScanTarget>`.

Port `target_json`, `shape`, `is_static_file`, `is_page` and `crawl_targets` from `scan_cmd.rs`, with these changes:

1. Every content type is kept (the old code kept only JSON and URL-encoded).
2. A `multipart` POST form (with `post_forms`) becomes a target with `multipart/form-data; boundary=----bosunform`. Non-file fields are parts with their value. A field of kind `file` is a part with `filename="bosun.txt"`, `Content-Type: text/plain`, body `bosun`. `"`, CR and LF are removed from field names.
3. The de-duplication key for a form or call with a body also holds its sorted field names, so two forms posting different fields to one address are both kept. *(Found while planning; not in the spec.)*

- [ ] **Step 1: Write the failing tests** (build `Report` values with `Report { forms: vec![..], ..Default::default() }`):
  - Port the `crawl_targets` tests from `scan_cmd.rs` (`requests_a_page_script_made_become_targets`, `static_files_are_not_targets_but_pages_and_endpoints_are`, `a_forms_field_types_go_with_its_target`, `a_form_that_names_a_cookie_is_scanned_with_it`, `a_crawl_with_static_files_and_many_products_yields_few_targets`) with the same assertions.
  - `a_multipart_form_becomes_a_target_only_when_posting`: fields `title=hi` (text) and `photo` (file). `from_crawl(&r, false)` is empty. With `true`: one POST target, `content_type` starts with `multipart/form-data; boundary=`, and `bosun_active::Req::from_target` of it has a point labelled `multipart:title` and none for `photo`.
  - `a_hostile_field_name_cannot_add_a_header`: field name `a"\r\nX-Evil: 1`; the body has no line starting `X-Evil`.
  - `a_script_call_keeps_its_xml_content_type`: a POST `Call` with `content_type: Some("application/xml")` yields `content_type == Some("application/xml")`.
  - `two_forms_on_one_address_with_different_fields_are_both_targets`: POST forms to `http://s.test/index.php` with field `q`, then `user`: 2 targets.
- [ ] **Step 2:** Run `cargo test -p bosun-api targets`. Expected: FAIL to compile (`targets` undefined).
- [ ] **Step 3:** Implement. Converting a `ScanTarget` to `bosun_active::Target` for the test: use the conversion `scan::build` already does, extracted as `impl ScanTarget { pub(crate) fn to_target(&self) -> Result<bosun_active::Target, String> }`.
- [ ] **Step 4:** Run `cargo test -p bosun-api targets`. Expected: PASS.
- [ ] **Step 5:** Commit: `Engine: build scan targets from a crawl; keep upload forms and content types`.

### Task 3: Build a target from a history request

**Files:**
- Modify: `crates/bosun-api/src/targets.rs`

**Interfaces:**
- Produces: `pub enum Unusable { Unparseable, BinaryBody, NotHttp }` and `pub fn from_flow(flow: &bosun_model::FlowDetail) -> Result<ScanTarget, Unusable>`.
- URL from `summary` scheme, host, port and the request line's target. Body de-chunked with `bosun_crawl::dechunk`. Headers kept except `Host`, `Content-Length`, `Connection`, `Proxy-Connection`, `Transfer-Encoding`, `Accept-Encoding`; `Cookie` and `Authorization` stay (the queued request is sealed).

- [ ] **Step 1: Write the failing tests:**
  - `a_history_post_keeps_its_headers_and_body`: `POST /login HTTP/1.1` with `Host`, `Cookie: s=1`, `Content-Type: application/json`, body `{"u":"a"}` gives method `POST`, that body and content type, `headers` holding `Cookie: s=1` and no `Host`.
  - `a_chunked_body_is_joined`.
  - `a_binary_body_is_unusable`: body bytes `[0xff, 0xfe, 0x00]` gives `Err(Unusable::BinaryBody)`.
  - `junk_is_unusable`: request bytes `b"nonsense"` gives `Err(Unusable::Unparseable)`.
- [ ] **Step 2:** Run `cargo test -p bosun-api targets`. Expected: FAIL (`from_flow` undefined).
- [ ] **Step 3:** Implement. Stored request bytes are untrusted input, so also add the fuzz target `fuzz/fuzz_targets/flow_target.rs` over a `#[doc(hidden)] pub fn fuzz_from_request_bytes(&[u8])`, with entries in `fuzz/Cargo.toml` and the CI matrix in `.github/workflows/ci.yml`.
- [ ] **Step 4:** Run `cargo test -p bosun-api targets`. Expected: PASS.
- [ ] **Step 5:** Commit: `Engine: build scan targets from history requests`.

### Task 4: `from_crawl` and `from_flows` in the API

**Files:**
- Modify: `crates/bosun-api/src/{targets,scan,schedule,crawl}.rs`, `docs/openapi.json`, `web/src/lib/api-types.ts`
- Test: `crates/bosun-api/tests/scan.rs`, `crates/bosun-api/tests/schedule.rs`

**Interfaces:**
- `ScanStartBody` gains: `targets` now `#[serde(default)]`; `from_crawl: Option<u64>`; `from_flows: Vec<i64>` (default empty, at most 2000); `post_forms: bool` (default false); `group: Option<bool>` (default true); `samples_per_shape: Option<usize>` (default 3). Exactly one of the three sources.
- Produces: `SourceSummary { targets: Vec<TargetRef>, grouped: Option<shapes::Summary>, out_of_scope: usize, unusable: usize, can_change_data: usize }`, `TargetRef { method: String, url: String }`, returned as `source` on the start reply only (absent for `targets`). `can_change_data` counts targets whose method is not `GET`, `HEAD` or `OPTIONS`.
- Produces: `pub(crate) async fn targets::resolve(st: &AppState, b: &mut ScanStartBody) -> Result<Option<SourceSummary>, Response>`; it fills `b.targets` and clears the source fields. Called first in `scan::start` and `schedule::add` (a schedule therefore keeps a fixed list until slice 2).
- `crawl` exposes `pub(crate) fn finished_report(st: &AppState, id: u64) -> Result<(Vec<String> /* start URLs */, bosun_crawl::Report), Response>`.

Rules:
- `from_crawl`: build with `from_crawl(report, post_forms)`, group unless `group == Some(false)`. A `stopped` crawl may be used. If no page loaded without error: 409 with the first page's error. If loaded but nothing to build: the start URLs as `GET` targets.
- `from_flows`: no grouping; drop exact duplicates (method, URL, body); `post_forms` is ignored.
- Both: targets the gate refuses (`Gate::check` with `FlowSource::Scanner`, in `spawn_blocking`) are dropped and counted. None left: 400 `every request is outside the scope`, or `no request can be scanned` when all were unusable.
- The 1-to-2000 check moves from `build` to the request-supplied `targets`; `build` allows up to 50 000.
- The `scan.start` audit entry names the source (`from crawl 3`, `from 5 history requests`).

- [ ] **Step 1: Write the failing tests** in `tests/scan.rs`, using `in_scope`, `post`, `get` and `bosun_testbed` as the first test there does:
  - `a_finished_crawl_can_be_scanned`: crawl the testbed, scan with `{"from_crawl": id}`; reply `source.targets` is non-empty, the scan ends `done` with at least one finding, and the audit log holds `from crawl`.
  - `a_crawl_source_is_refused_when_unknown_or_unfinished`: id 999 is 404; a running crawl is 409.
  - `history_requests_can_be_scanned_and_outside_ones_are_counted`: `recorded_exchange` one in-scope and one out-of-scope flow; `out_of_scope == 1`; with only the outside one, 400 containing `outside the scope`.
  - `exactly_one_source_is_required`: `targets` with `from_crawl` is 400; neither is 400.
  - `built_targets_are_not_limited_to_2000`: a unit test on `scan::build` with 2001 targets returns `Ok`; the request-level check still rejects 2001 given `targets`.
- [ ] **Step 2:** In `tests/schedule.rs`: `a_schedule_made_from_a_crawl_keeps_the_built_targets`: its `targets` count is above 0 and it still fires after the crawl is gone from memory.
- [ ] **Step 3:** Run `cargo test -p bosun-api --test scan --test schedule`. Expected: the new tests FAIL.
- [ ] **Step 4:** Implement. A viewer calling either source must get 403: `require(Role::Tester)` stays ahead of `resolve`.
- [ ] **Step 5:** `BLESS=1 cargo test -p bosun-api --test api openapi`, then `cd web && npm run gen:api && npm run check`.
- [ ] **Step 6:** Run `cargo test -p bosun-api`. Expected: PASS.
- [ ] **Step 7:** Commit: `API: scan a finished crawl or chosen history requests`.

### Task 5: The CLI uses `from_crawl`

**Files:**
- Modify: `crates/bosun/src/scan_cmd.rs`, `crates/bosun/tests/scan_cmd.rs`

**Interfaces:**
- Consumes: `from_crawl`, `post_forms`, `group`, `samples_per_shape`, reply `source`; `bosun_api::targets::from_request`.

After the crawl, send one scan with `from_crawl`. Delete `target_json`, `shape`, `is_static_file`, `is_page`, `crawl_targets`, `browser_crawl_error` and their tests (moved in Task 2). `--import` and `--no-crawl` still send `targets`, built with `from_request`, and keep the batching. A crawled site is now one scan, so `--max-requests` limits the whole of it: change that flag's help text to say so (it stays per batch for `--import`).

- [ ] **Step 1: Write the failing test** `an_imported_xml_request_keeps_its_content_type` in `scan_cmd.rs`: `import_targets` of a HAR holding a `POST` with `Content-Type: application/xml` yields that content type. Run `cargo test -p bosun an_imported_xml`. Expected: FAIL (null).
- [ ] **Step 2:** Make the changes. Print the same "N targets in M shapes" and target lines from `source`. `--trace` takes `targets` from `source.targets`.
- [ ] **Step 3:** Run `cargo test -p bosun && cargo clippy --all-targets -- -D warnings`. Expected: PASS.
- [ ] **Step 4:** Commit: `CLI: scan the crawl through the engine's target building`.

### Task 6: The UI buttons and the parity test

**Files:**
- Modify: `web/src/pages/Spider.svelte`, `web/src/pages/History.svelte`, `web/src/lib/builtin.ts`
- Create: `e2e/tests/14-scan-parity.spec.ts`

**Interfaces:**
- Consumes: the Task 4 body and `source` reply.

Behaviour:
- Spider: a button `Scan what was found` (`data-testid="spider-scan"`), enabled when the crawl is `done` or `stopped`, sends `{from_crawl, post_forms}` where `post_forms` is a checkbox `Include POST forms (can change data)`, off by default. It shows `N targets, M outside the scope`, then `workspace.reveal('scans', 'flow')`.
- History: command `flow.scan` in `builtin.ts`, menu item `Scan` (`Scan (K can change data)` when K of the selected rows are not `GET`, `HEAD` or `OPTIONS`), sends `{from_flows: ids}`; same notice and reveal. Hidden when the user cannot edit.
- Errors from the API are shown as the other panels show them.

- [ ] **Step 1: Write the Playwright test** `the UI and the command line scan the same targets`: crawl the e2e testbed in the Spider panel, press `spider-scan` and capture `source.targets` from the `POST /scan/scans` response; run the `bosun` binary (`binary('bosun')` from `e2e/engine.ts`) as `scan <TESTBED> --allow-private --trace <file>` with the same depth and page limits; assert the two sorted `METHOD URL` lists are equal.
- [ ] **Step 2:** Add `scanning a history request starts a scan of it`: context menu `Scan` on one row, the Scans panel lists a scan with 1 target.
- [ ] **Step 3:** `cargo build -p bosun -p bosun-lookout -p bosun-testbed && cd e2e && npm test -- 14-scan-parity`. Expected: FAIL (no button).
- [ ] **Step 4:** Implement the UI. `cd web && npm run check && npm run build`, rebuild `bosun`, rerun Step 3. Expected: PASS. If the target lists differ because the two crawls were given different options, fix the options, not the assertion.
- [ ] **Step 5:** Commit: `UI: scan what the spider found, or chosen history requests`.

### Task 7: Docs and the recall gate

**Files:**
- Modify: `docs/api.md`, `docs/threat-model.md`, `docs/benchmarks.md`, `roadmap.md`

- [ ] **Step 1:** `api.md`: the two sources and their fields. `threat-model.md`: history requests, with their credentials, can be replayed by a scan (Tester role, scope-checked, sealed in the queue, audited); upload forms are sent when POST forms are on, so a scan may upload small text files. `benchmarks.md`: the runs pass `--post-forms --ignore-robots`.
- [ ] **Step 2:** `scripts/preflight.sh --full`. Expected: exit 0.
- [ ] **Step 3:** Recall gate. If `docker ps` shows `bosun-bench-*` containers this session did not start, ask the owner before running: the harness removes them. Then `scripts/bosun.sh container && python3 bench/run.py run --targets dvwa,vampi,webgoat-browser --tools bosun && python3 bench/run.py gate`. Expected: exit 0, no expected case lost. Record requests and seconds in `benchmarks.md`; upload forms may add findings and requests.
- [ ] **Step 4:** Commit: `Docs: scan sources; bench gate for shared target building`.
