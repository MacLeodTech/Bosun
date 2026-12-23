# Phase 1: Five Misses in Existing Checks, Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the five misses the item 7 bench run turned up.

**Architecture:** Each is a local change in the check that misses, proved by a planted testbed case and its safe twin.

**Tech Stack:** Rust 2024, tokio; `bosun-active`, `bosun-browser`, `bosun-api`, `bosun-testbed`, `bosun-checks`; `bench/run.py`.

**Spec:** `docs/superpowers/specs/2026-12-23-scanner-gaps-design.md`

## Global Constraints
- Branch `scanner-improvements`, worktree `~/projects/bosun-scan-targets`. Commit locally; never push.
- `export TMPDIR=$PWD/target/tmp; CARGO_BUILD_JOBS=4`; never `--workspace`.
- `cargo test` and `cargo clippy --all-targets -- -D warnings` pass at the end of each task.
- No new code dependency. A wordlist needs its licence checked and recorded.
- Probes change no data unless the check is destructive and allowed.

## Review Focus
1. A scan with `Authorization` headers must not send them from the browser to hosts outside the scope (Task 2).
2. A plain anchor (`#top`) must not be treated as a route (Task 3).
3. A select that the server does check against its list must still give no SQL injection finding (Task 1).
4. A site that refuses every upload must give no finding from the second attempt (Task 4).
5. Two targets differing only in hash route must both be tested, within the 50-URL browser cap (Task 3).

---

### Task 1: SQL injection on fixed-choice fields

**Files:**
- Modify: `crates/bosun-active/src/checks.rs` (`run`, `skip_differential`, about lines 195-295)
- Modify: `crates/bosun-active/tests/fields.rs:139`
- Modify: `crates/bosun/src/scan_cmd.rs:683` (the `choice_points` message)
- Modify: `docs/scan-cli.md` or wherever `--no-prune` is described (`grep -rn "fixed set" docs`)

**Interfaces:** none new. `choice_points` keeps its name and now counts points XPath and LDAP left out.

- [ ] **Step 1:** Replace the test `a_field_that_is_one_of_a_fixed_set_gets_only_the_cheap_checks` with
  `a_field_that_is_one_of_a_fixed_set_still_gets_sql_injection`: with `("color","select")` and checks sqli-error,
  -boolean, -time, `changed(&seen,"color","red")` equals the count with `("color","text")`. Add
  `a_fixed_set_field_is_still_left_out_of_xpath_and_ldap`: with checks `active-xpath-injection` and
  `active-ldap-injection`, `few * 3 < many` and `choice_points == 1`.
- [ ] **Step 2:** `cargo test -p bosun-active --test fields` : first test FAILS.
- [ ] **Step 3:** Boolean and time use only the inert rule (`skip_differential(sh, FieldClass::Free)` semantics);
  XPath and LDAP keep passing `class`. Update the CLI sentence to "XPath and LDAP".
- [ ] **Step 4:** `cargo test -p bosun-active -p bosun` : PASS.
- [ ] **Step 5:** Commit `fix(scan): test fixed-choice fields for SQL injection`.

### Task 2: Browser checks use the scan's credentials

**Files:**
- Modify: `crates/bosun-browser/src/domxss.rs` (`scan_url`, `run_probe`)
- Modify: `crates/bosun-browser/src/desync.rs` (`scan_url`)
- Modify: `crates/bosun-api/src/browsercrawl.rs:173` (`browser_checks`)
- Modify: `crates/bosun-api/src/scan.rs:~1019` (the call)

**Interfaces (produces):**
- `domxss::scan_url(pool, policy, url, headers: &[(String, String)], seed, limits, stop)`
- `desync::scan_url(pool, policy, url, headers: &[(String, String)], seed)`
- `browsercrawl::browser_checks(st, targets, ctl, checks, verify_tls, headers: &[(String, String)])`

- [ ] **Step 1:** In `domxss.rs` tests, `every_probe_is_loaded_with_the_headers_given`: with `MockEngine` and
  `[("Cookie","s=1")]`, every loaded page recorded the header (`engine.headers()`, as in `crawl.rs:941`); with
  `&[]` none is set.
- [ ] **Step 2:** Run it: FAILS to compile (new parameter).
- [ ] **Step 3:** `run_probe` calls `page.set_headers(&p.url, headers)` before `trace` when not empty.
- [ ] **Step 4:** In `scan.rs`, pass `opts.headers`, extended with `session.headers().await` when there is a session
  (keep a clone of the `Arc` before `scan_with_session` takes it). A session error is put in `session_error`.
- [ ] **Step 5:** API test in `scan.rs`: `browser_headers` (a new private helper returning that list) holds the
  session's cookie over a `-H` header of the same name.
- [ ] **Step 6:** Real browser: add testbed page `/dom/private-query` (the `query` sink, 403 without cookie `s=1`)
  and in `crates/bosun-browser/tests/real_browser.rs` assert it is found with the header and not without.
- [ ] **Step 7:** `cargo test -p bosun-browser -p bosun-api -p bosun-testbed` PASS; commit
  `fix(scan): load DOM XSS and desync probes with the scan's login`.

### Task 3: DOM XSS through hash-route parameters, and `<select>` breakouts

**Files:**
- Modify: `crates/bosun-browser/src/domxss.rs` (`Source`, `probe_for`, `payloads`, `scan_url`)
- Modify: `crates/bosun-api/src/browsercrawl.rs:187-194` (URL collection, extracted as `browser_urls`)
- Modify if the new test needs it: `crates/bosun-api/src/targets.rs` (`from_request`, to keep a route fragment)
- Modify: `crates/bosun-testbed/src/lib.rs:286` (`dom_page`)

**Interfaces (produces):** `Source::HashQuery(String)`; `domxss::hash_query_names(url) -> Vec<String>`;
`browsercrawl::browser_urls(targets: &[bosun_active::Target]) -> Vec<String>`. A route is a fragment starting `/`
or `!/` (as `crawl::route`).

- [ ] **Step 1:** Unit tests: `hash_query_names("http://a/#/search?q=1&n=2") == ["q","n"]`;
  `hash_query_names("http://a/p#top?x=1")` is empty; `probe_for(.., &Source::HashQuery("q".into()), "v w")` gives
  `http://a/#/search?q=v%20w&n=2`; `browser_urls` keeps `#/search?q=1`, drops `#top`, dedupes, caps at 50;
  `targets::from_crawl` on a page `http://a/#/search?q=1` keeps the route.
- [ ] **Step 2:** Run: FAIL.
- [ ] **Step 3:** Implement. `Source::label()` says "hash route parameter `q`". HTML sinks get one more payload,
  `</option></select><img src=x onerror="...">`.
- [ ] **Step 4:** Testbed pages `route` and `route-safe` (a parameter of `location.hash` into `innerHTML` or
  `textContent`) and `select` (`document.write` inside `<select><option>`); assert in `real_browser.rs`.
- [ ] **Step 5:** `cargo test` PASS; commit `fix(scan): DOM XSS in hash-route parameters and inside select lists`.

### Task 4: Upload with an image content type

**Files:**
- Modify: `crates/bosun-active/src/extra.rs:317-400` (`with_upload`, `file_upload`)
- Modify: `crates/bosun-testbed/src/extra.rs:222,647` (route `/upload-typecheck`)
- Modify: `crates/bosun-active/tests/more_checks.rs`

**Interfaces:** `fn with_upload(body, name, content, part_type: Option<&str>) -> Option<String>` replaces or adds the
part's `Content-Type` when `Some`.

- [ ] **Step 1:** Tests: unit, `with_upload(.., Some("image/png"))` sets the part's header; integration,
  `/upload-typecheck` (201 only when the part says `image/*`, any extension) gives a finding whose detail says the
  content type was claimed; `/upload-safe` still gives none.
- [ ] **Step 2:** Run: FAIL.
- [ ] **Step 3:** When an extension is refused, send it once more with `Some("image/png")`. Stop at the first find.
- [ ] **Step 4:** `cargo test -p bosun-active` PASS; commit `fix(scan): try an image content type on script uploads`.

### Task 5: A fuller weak JWT secret list

**Files:**
- Create: `crates/bosun-checks/src/builtin/jwt-secrets.txt` and `jwt-secrets.LICENSE`
- Modify: `crates/bosun-checks/src/passive.rs:530`, `crates/bosun-checks/src/lib.rs`
- Modify: `crates/bosun-active/src/extra.rs:380` (delete `WEAK_SECRETS`), `THIRD_PARTY` notices if the repo has them

**Interfaces:** `pub fn bosun_checks::jwt_secrets() -> &'static [&'static str]` (from `include_str!`, plus `""`).

- [ ] **Step 1:** Find a public list and read its licence file (candidate: the `jwt.secrets.list` in
  `wallarm/jwt-secrets`; its licence is **not yet verified**). If it is not MIT, BSD, Apache or CC0, stop and ask.
- [ ] **Step 2:** Test in `passive.rs` and `bosun-active`: a token signed `HS256` with `random` (VAmPI's documented
  key, expected in any such list; if the chosen list lacks it, use another entry from the list and do not add
  `random` by hand) is reported by both; a 32-byte random key is not. Run: FAIL.
- [ ] **Step 3:** Add the file and point both checks at it. Time the check on 100 tokens; keep under 1 s.
- [ ] **Step 4:** `cargo test`, `cargo deny --workspace check` PASS; commit `feat(scan): weak JWT secrets from a public list`.

### Task 6: Measure

- [ ] **Step 1:** Build `bosun:local`; `python3 bench/run.py run --tools bosun --targets dvwa,dvwa-medium,dvwa-high,dvwa-impossible,juice-shop-browser,juice-shop-api,vampi`.
- [ ] **Step 2:** Expected: medium `sqli` and `sqli_blind` found, medium `upload` found, no `safe` case flagged, no
  expected case lost. Record requests before and after per target. A miss here is investigated, not written off.
- [ ] **Step 3:** `python3 bench/run.py baseline --targets ...`, review the diff, update `docs/benchmarks.md` and
  `docs/scanner-improvements.md`, run `scripts/preflight.sh --full`; commit.
