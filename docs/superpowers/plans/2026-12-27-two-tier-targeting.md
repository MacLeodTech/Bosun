# Two-tier targeting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An input that has shown no reaction gets a short set of tests instead of the full one, with no finding lost.

**Architecture:** The inert judgment in `crates/bosun-active/src/inert.rs` gains two conditions (no reflection, no error)
and becomes "quiet". Each shortened check asks `inert::is_quiet()` when it builds its payload list, so an input that
starts reacting part-way gets the full list from then on. Running reacting inputs first is a separate, optional last task.

**Tech Stack:** Rust 2024, tokio, the existing `bosun-active` engine and its tests with an in-process server.

**Spec:** `docs/superpowers/specs/2026-12-26-two-tier-targeting-design.md`

## What the measurement found (2026-12-27)

Raw results: `/home/plex/docker/storage/backups/bosun/2026-12-26-browser-reach/measure-results/`.

| | DVWA | Benchmark |
|---|---|---|
| Inputs counted / judged quiet | 291 / 24% | 38,252 / 52% |
| Requests going to quiet inputs | 23% | 41% |
| Findings on quiet inputs | 3 of 19 input findings | 16 of 833 |

- The design's stop line (a quarter of requests) is passed on the Benchmark, not on DVWA.
- The 3 DVWA findings are command injection (`;echo`), open redirect and session. All three probes stay below.
- Of the 16 on the Benchmark, 1 is `/etc/passwd` path traversal and 15 are the LDAP error probe. The engine skips LDAP
  on an inert point, and reaches these only when a later probe changes the page or the field is a fixed list.
  A shorter set removes some of those later probes, so **Task 1 is required before any check is shortened**.
  XPath needs no such rule: its error probes are the two quotes, which the first probes already send.
- 49 reflected XSS findings through `Referer` are not tied to an input and are unaffected.
- **Expected saving: about 11% of requests on the Benchmark and 7% on DVWA.** This is an estimate from requests per
  check per quiet input, not a measurement. The 41% above is what quiet inputs cost in full, not what can be saved.

## Departures from the design, for the owner to decide

1. SSTI, open redirect, CRLF, NoSQL, RFI and deserialization are not shortened: each already sends one request per
   engine family, or under 3 per input.
2. The short set applies at Medium strength only. High asks for everything; Low is already short.
3. Tests use an in-process server in `crates/bosun-active/tests/`, like `tests/inert.rs`, not the testbed crate.
4. Task 4 (order) saves no requests. It matters only to a scan cut off by a limit, and can be dropped or done later.

## Global Constraints

- Every finding keeps its current proof and re-verification.
- No new dependency. No change to scope checks or what may be sent to a non-test system.
- `--no-prune` (`Options::prune == false`) gives every input the full set.
- Anything uncertain is not quiet.
- A bug fix or behaviour change gets a test that fails without it. Commit only when the owner asks.

## Review Focus

- A page that changes on its own (clock, token) between plain requests: the input is not quiet.
- A probe answered with a server error that has no error text: not quiet.
- An input that becomes reactive part-way: the remaining checks get the full lists.
- Re-verification of a finding from a short set: the second run must send the probe that found it.
- A cookie input: `;` is still percent-encoded in the short command set.

---

### Task 1: The quiet judgment, and LDAP error probes on quiet inputs

**Files:**
- Modify: `crates/bosun-active/src/inert.rs`, `crates/bosun-active/src/checks.rs` (`run`, the LDAP arm),
  `crates/bosun-active/src/lib.rs` (answer counters, `inert::observe` call)
- Test: `crates/bosun-active/tests/tiers.rs` (new)

**Interfaces:**
- Produces: `pub(crate) fn is_quiet() -> bool` in `inert.rs`: `is_inert()` and the marker has not come back
  (`echoed() != Some(true)`) and no answer so far was a server error or carried a database error.
- Produces: `Answers::quiet_points: u64`, counted once per unit that any check shortened.

- [ ] **Step 1: Write the failing tests** in `tiers.rs`, with a server like the one in `tests/inert.rs`:
  - `an_ldap_error_on_a_quiet_input_is_found`: `/dir?u=x` answers the same page to everything except a value
    containing `)` without `*`, which gets `javax.naming.directory.InvalidSearchFilterException`. Assert a finding with
    check `active-ldap-injection`.
  - `a_quiet_input_gets_no_comparisons`: `/static?a=1` sends at most 2 LDAP requests and no XPath ones.
- [ ] **Step 2: Run** `cargo test -p bosun-active --test tiers`. Expected: `an_ldap_error_on_a_quiet_input_is_found` FAILS with no finding.
- [ ] **Step 3: Implement.** Keep an `errored: bool` in `inert::Log`, set by `observe`. In `run`, call LDAP
  when `compare || choice || is_quiet()`; `compare` stays false on a skipped point.
- [ ] **Step 4: Run** `cargo test -p bosun-active`. Expected: PASS. `a_point_that_ignores_its_value_is_not_given_the_boolean_checks`
  in `inert.rs` asserts zero requests: change it to at most 2 LDAP requests per input and none for the other two.
- [ ] **Step 5: Unit tests** in `inert.rs` for `is_quiet`: false when the marker came back, after a 500, after a SQL
  error text, and when two plain requests differ; true for a steady page with 3 matching probes.

### Task 2: Short command and path traversal sets

**Files:**
- Modify: `crates/bosun-active/src/checks.rs` (`cmd_injection`, `path_traversal`)
- Test: `crates/bosun-active/tests/tiers.rs`

**Interfaces:**
- Consumes: `inert::is_quiet()`.
- Produces: `pub(crate) fn short(sh: &Shared) -> bool` in `checks.rs`: `prune`, Medium strength and `is_quiet()`;
  counts `quiet_points` once per unit. Task 3 uses it.

Short lists:

| Check | Quiet input gets |
|---|---|
| Command injection | `{orig};echo $((a*b))`, then the `;sleep` pair (cookie encodings as now) |
| Path traversal | `../../../../../../../../etc/passwd`, `..\..\..\..\..\..\windows\win.ini`, then `path_open_oracle` |

- [ ] **Step 1: Write the failing tests:**
  - `a_quiet_input_gets_the_short_command_and_path_sets`: on `/static?a=1`, `by_check["active-cmd-injection"]` and
    `by_check["active-path-traversal"]` are lower with prune on than off.
  - `a_blind_command_injection_on_a_quiet_input_is_found`: the server waits 2 s for `;sleep 2`, same page always.
  - `a_path_that_is_only_opened_is_found_on_a_quiet_input`: the answer differs for `dev/null` and `dev/null/<x>` only.
  - `a_safe_twin_reports_nothing`: `/static` has no findings for either check.
  - `a_quiet_cookie_keeps_the_encoded_semicolon`: a server that waits 2 s only for `%3Bsleep%202` in a cookie
    (the form `cookie_encoded` sends) reports a finding.
  - `an_input_that_reacts_later_gets_the_full_lists`: the server changes its page for `etc/passwd`; the command
    check, which runs before, stays short and the code check, which runs after, is not shortened.
- [ ] **Step 2: Run** `cargo test -p bosun-active --test tiers`. Expected: the first FAILS (equal counts), others pass.
- [ ] **Step 3: Implement** `short` and the two shorter lists.
- [ ] **Step 4: Run** `cargo test -p bosun-active`. Expected: PASS.

### Task 3: Short code injection and time-based SQL sets

**Files:**
- Modify: `crates/bosun-active/src/code.rs` (`code_injection`), `crates/bosun-active/src/checks.rs` (`sqli_time`)
- Test: `crates/bosun-active/tests/tiers.rs`

**Interfaces:**
- Consumes: `checks::short`.

Short lists:

| Check | Quiet input gets |
|---|---|
| Code injection (6 of 11) | PHP `';F(A*B);//`, Python `'+F(A*B)+'`, JavaScript `'+F(A*B)+'`, and bare `F(A*B)` for each |
| Time-based SQL (5 of 10) | `' AND SLEEP`, ` AND SLEEP`, `';SELECT pg_sleep`, `';WAITFOR DELAY`, `' AND 1=DBMS_PIPE.RECEIVE_MESSAGE` |

- [ ] **Step 1: Write the failing tests:** `a_quiet_input_gets_the_short_code_and_time_sets` (counts lower with prune
  on; at High strength equal), `a_blind_sql_delay_on_a_quiet_input_is_found` (server waits 2 s for `pg_sleep(2)`),
  `code_run_on_a_quiet_input_is_found` (server prints the product for `str(a*b)` only, otherwise the same page).
- [ ] **Step 2: Run** them. Expected: the first FAILS.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test -p bosun-active`. Expected: PASS.

### Task 4 (optional): Run reacting inputs first

**Files:**
- Modify: `crates/bosun-active/src/lib.rs` (`scan_with_session`, `run_unit`), `checks.rs` (`run`), `inert.rs`
- Test: `crates/bosun-active/tests/tiers.rs`

**Interfaces:**
- Produces: `inert::State` (the unit's `Log`, held between phases); `Shape` becomes `(u16, u64)` with a hash of the
  body, so holding every unit does not hold every page.
- Phase one: custom point checks, SQL error, reflected XSS. Phase two: the rest, units that are not quiet first.

- [ ] **Step 1: Write the failing test** `a_capped_scan_tests_the_reacting_input_first`: one quiet and one reacting
  input, `max_requests` enough for both first probes and one full set; the reacting input's injection is reported.
- [ ] **Step 2: Run** it. Expected: FAIL.
- [ ] **Step 3: Implement** the two phases, keeping retries of throttled units and held findings per unit.
- [ ] **Step 4: Run** `cargo test -p bosun-active`. Expected: PASS.

### Task 5: Report, documents and measurement

**Files:**
- Modify: `crates/bosun/src/scan_cmd.rs` (summary lines and counter list), `crates/bosun-api/src/scan.rs`,
  `docs/openapi.json`, `web/src/lib/api-types.ts`, `bench/run.py` (counter list), `docs/ci.md`, `docs/benchmarks.md`

- [ ] **Step 1:** Add `quiet_points` beside `inert_points` everywhere it appears. Summary line:
  "{n} point(s) showed no reaction and got a shorter set of tests (--no-prune tests them in full)".
- [ ] **Step 2:** `BLESS=1 cargo test -p bosun-api --test api openapi`, then `cd web && npm run gen:api`.
- [ ] **Step 3:** `scripts/preflight.sh --full`. Expected: pass.
- [ ] **Step 4:** Run DVWA and the Benchmark before and after with `bench/run.py`, on an otherwise idle machine.
  Pass: no lost detection, no new false positive. Record requests and time in `docs/benchmarks.md`. If the saving is
  under 5% of requests, report that and ask before going on.
