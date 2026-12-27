# Headers set by page scripts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Keep the request headers a page's script set, send them with the scan target, and test their values.

**Architecture:** The browser crawl keeps the headers on each `Call`, leaving out the browser's own and the ones the crawl was given. A single classifier in `bosun-crawl` says what each name is. `from_crawl` puts the kept headers on the scan target and lists the testable names in `test_headers`, which the active engine turns into the insertion points it already has (`Point::Header`).

**Tech Stack:** Rust (bosun-crawl, bosun-browser, bosun-api, bosun-active, bosun-testbed); generated OpenAPI and TypeScript types. No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-27-page-headers-design.md`

**Status (2026-12-27):** spec and plan approved by the owner, to be built later. No code written yet. When it is built: in one session, task by task, with one review of the whole branch at the end.

## Global Constraints

- Left out, by name, ignoring case: `accept`, `accept-encoding`, `accept-language`, `cache-control`, `connection`, `content-length`, `content-type`, `cookie`, `dnt`, `host`, `if-modified-since`, `if-none-match`, `origin`, `pragma`, `priority`, `range`, `referer`, `upgrade-insecure-requests`, `user-agent`, and any name starting `sec-` or `proxy-`.
- Sent unchanged: `authorization`, `x-requested-with`, `traceparent`, `tracestate`, `baggage`, `sentry-trace`, `x-request-id`, and any name containing `csrf`, `xsrf`, `token`, `auth`, `session`, `api-key` or `apikey`.
- Sent and tested: everything else.
- A header the crawl was given is not kept and never tested.
- At most 8 headers a call. Name at most 64 bytes of header-token characters, value at most 1024 bytes on one line. A header over a limit is dropped whole, never cut short.
- Every request still passes the scope gate. No new dependency.
- Branch `page-headers`. Commit only when the owner asks; skip the commit steps until then.

## Where this plan goes beyond the spec

- **Access-control testing** replays crawl requests as another account and as nobody. It drops only `Cookie`, `Authorization` and the accounts' own headers, so a kept `X-Auth-Token` would sign the "nobody" request in and report a false finding. Task 2 drops every credential-like header there. This also changes requests taken from history that carry such a header today.
- **Strength:** header values are tested at medium and high, like the existing form-field headers, not at low.

## Review Focus

- A page sets its own `Authorization` after logging in, and the scan signs in by `session`: the scan's sign-in should still win, or the finding should not be an access one.
- A script adds a header whose name changes on every call (`X-Req-8f3a`): the crawl should stay within its call limit and not treat each as new for ever.
- A header given with `-H` in different letter case from the request's: it must still be recognised and left alone.
- Two calls to one address that differ only in a tested header name: both should be scanned, through dedup and through grouping.
- An application that rejects a request whose custom header value is odd (versioning: `X-Api-Version: 2`): other insertion points must still be tested with the original value.

---

### Task 1: The crawl keeps the headers

**Files:**
- Create: `crates/bosun-crawl/src/headers.rs` (export from `lib.rs`)
- Modify: `crates/bosun-crawl/src/lib.rs` (`Call`), `crates/bosun-browser/src/crawl.rs`, `crates/bosun-browser/src/clicks.rs`, `crates/bosun-api/src/crawl.rs` (`CrawlCall`)
- Test: the unit-test modules of `headers.rs`, `crawl.rs` and `clicks.rs`

**Interfaces:**
- Produces: `pub enum HeaderKind { Left, Sent, Tested }`, `pub fn header_kind(name: &str) -> HeaderKind`, `pub fn is_credential(name: &str) -> bool` (`authorization`, or a name containing `token`, `auth`, `session`, `api-key` or `apikey`, and not containing `csrf` or `xsrf`), `pub fn kept_headers(sent: &[(String, String)], given: &[(String, String)]) -> Vec<(String, String)>`.
- Produces: `Call.headers: Vec<(String, String)>` and the same on `CrawlCall`, both `#[serde(default, skip_serializing_if = "Vec::is_empty")]`.
- Changes: `call_key` takes the sorted, lower-cased names of the `Tested` headers into the key.

- [ ] **Step 1: Write the failing tests**

```rust
// headers.rs
assert_eq!(header_kind("Sec-Fetch-Mode"), HeaderKind::Left);
assert_eq!(header_kind("User-Agent"), HeaderKind::Left);
assert_eq!(header_kind("X-CSRF-Token"), HeaderKind::Sent);
assert_eq!(header_kind("Traceparent"), HeaderKind::Sent);
assert_eq!(header_kind("X-Theme"), HeaderKind::Tested);
assert!(is_credential("X-Auth-Token") && is_credential("Authorization"));
assert!(!is_credential("X-CSRF-Token") && !is_credential("X-Theme"));
// kept_headers: browser's own gone; "x-team" given as "X-Team" gone; nine custom headers give 8;
// a 1025-byte value and a value with "\n" are dropped, not shortened.
```

In `crawl.rs`, `the_headers_a_script_set_are_kept_on_the_call`: a mock page whose XHR sends `X-Theme: blue`, `User-Agent` and a header the crawl was given; `report.calls[0].headers == [("X-Theme", "blue")]`.
In `clicks.rs`, `a_new_header_name_is_something_new`: two XHRs to one address, the second adding `X-Theme`, have different `call_key`s; differing only in the value of `X-Theme`, the same key.

- [ ] **Step 2: Run them and see them fail**

Run: `cargo test -p bosun-crawl -p bosun-browser header`
Expected: FAIL to compile, `header_kind` not found.

- [ ] **Step 3: Implement** the classifier, fill `Call.headers` with `kept_headers(&o.request_headers, &opts.headers)` where the XHR call is pushed, and add the names to `call_key`.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p bosun-crawl -p bosun-browser -p bosun-api`
Expected: PASS

- [ ] **Step 5: Commit** `feat: keep the headers a page's script sets on the calls it makes`

### Task 2: The scan sends and tests them

**Files:**
- Modify: `crates/bosun-active/src/lib.rs` (`Target`), `crates/bosun-active/src/points.rs`, `crates/bosun-api/src/scan.rs` (`ScanTarget`), `crates/bosun-api/src/targets.rs`, `crates/bosun-api/src/shapes.rs`, `crates/bosun-api/src/access.rs`, `docs/openapi.json`, `web/src/lib/api-types.ts`, `docs/threat-model.md`
- Test: the unit-test modules of `points.rs`, `targets.rs`, `shapes.rs`, `access.rs`

**Interfaces:**
- Consumes: `header_kind`, `is_credential`, `Call.headers`.
- Produces: `test_headers: Vec<String>` on `Target` and `ScanTarget` (`#[serde(default)]`; for `ScanTarget` also skipped when empty). `Req::points(s)` adds `Point::Header(name)` for each listed name that is among the request's headers and passes `field_as_header`, at most 8, when `s != Strength::Low`.

- [ ] **Step 1: Write the failing tests**
  - `points.rs`, `a_listed_header_is_an_insertion_point`: with `test_headers = ["X-Theme"]`, Medium points contain `Header("X-Theme")` once, Low do not; `bytes` with a payload there replaces the value and keeps one `X-Theme` line; a listed `Host` adds nothing.
  - `targets.rs`, `a_crawled_call_carries_its_headers`: a GET call with `X-Theme` and `X-CSRF-Token` yields a target with both in `headers` and only `X-Theme` in `test_headers`; two calls differing only in a tested name yield two targets.
  - `shapes.rs`, `a_tested_header_name_splits_a_shape`: two such targets fall in two groups.
  - `access.rs`, `a_credential_header_is_not_replayed_for_another_account`: `request()` for a target with `X-Auth-Token`, `X-Session-Id` and `X-Theme` yields bytes holding `X-Theme` and neither of the others.

- [ ] **Step 2: Run them and see them fail**

Run: `cargo test -p bosun-active -p bosun-api header`
Expected: FAIL, `test_headers` unknown.

- [ ] **Step 3: Implement.** `from_crawl` passes `c.headers` to `from_request` for GET and body calls alike (with `Content-Type` as now) and sets `test_headers`; `Found::add` and `shapes::key` include the sorted, lower-cased tested names; `access::request` adds `!is_credential(&k)` to its `retain`. Fix the struct literals the compiler lists.

- [ ] **Step 4: Regenerate and run**

Run: `BLESS=1 cargo test -p bosun-api --test api openapi && (cd web && npm run gen:api && npm run check) && cargo test -p bosun-active -p bosun-api`
Expected: PASS, and the diff of the two generated files shows only `test_headers` and `CrawlCall.headers`.

- [ ] **Step 5: Add to `docs/threat-model.md`** that header values a page set are stored with the crawl and the target, as bodies are, and that access testing does not replay credential-like ones.

- [ ] **Step 6: Commit** `feat: send and test the headers a page's script set`

### Task 3: Proof against a real browser

**Files:**
- Modify: `crates/bosun-testbed/src/lib.rs`
- Test: `crates/bosun-browser/tests/real_browser.rs`, `crates/bosun-active/tests/testbed.rs`

**Interfaces:**
- Consumes: `Call.headers`, `Target.test_headers`.
- Produces: testbed pages `/themed` and `/themed-safe`, whose script fetches `/api/theme` (`/api/theme-safe`) with `X-Theme: blue`; the answer is HTML holding the header's value, unescaped on the first and escaped on the second.

- [ ] **Step 1: Write the failing tests**
  - `real_browser.rs`, `a_header_a_script_sets_reaches_the_report`: crawling `/themed` gives a call to `/api/theme` with `("X-Theme", "blue")` among its headers and no `User-Agent`.
  - `testbed.rs`, `a_listed_header_is_tested`: scanning `/api/theme` with that header listed, checks `active-xss`, finds one finding at `header:X-Theme`; `/api/theme-safe` finds none.

- [ ] **Step 2: Run them and see them fail**

Run: `cargo test -p bosun-active --test testbed listed_header && cargo test -p bosun-browser --test real_browser header`
Expected: FAIL, 404 from the testbed. (The browser test skips without Chromium; it must run, not skip.)

- [ ] **Step 3: Add the four testbed routes.**

- [ ] **Step 4: Run the tests, then the whole suite**

Run: `scripts/preflight.sh --full`
Expected: Preflight passed.

- [ ] **Step 5: Compare on the click-driven Benchmark cases**, before and after. That target is not in `bench/`: take `target/tmp/clickbench` from `~/docker/storage/backups/bosun/2026-12-27-worktree-cleanup/scan-targets-scratch.tar.gz`.
Expected: nothing lost. Report any gain or none; the spec expects little there.

- [ ] **Step 6: Commit** `test: a header a script sets is crawled and tested`
