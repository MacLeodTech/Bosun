# Phase 3: New Checks, Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task.

**Spec:** `docs/superpowers/specs/2026-12-23-scanner-gaps-design.md`

Tasks give the rule, the files and the proof. Before starting each, re-read the code it names and write its test
steps in full (a short amendment to this file). **Tasks 1 and 6 need the rule approved first.**

## Every task includes
Testbed case and safe twin in `crates/bosun-testbed`; failing test; entry in `CHECKS`,
`crates/bosun-active/tests/coverage.rs` and `bench/classes.json`; a real-application case from the project's own
documentation where one exists; `docs/threat-model.md` if it changes what a scan sends; request cost recorded.

## Review Focus
1. CSRF on a token-authenticated (bearer header) API: no finding, a browser does not send it by itself.
2. NoSQL operators on an app that just ignores unknown parameters: no finding.
3. Arithmetic echoed by a calculator feature: needs two different sums and a safe control.
4. Discovery on a site that answers 200 to everything: no new targets.
5. Lockout probing never uses the account the scan is signed in as.

---

### Task 1: CSRF (`active-csrf`, CWE 352) — approve the rule first
Candidates: POST/PUT/PATCH/DELETE forms and requests, in a scan whose login is a **cookie**. Report when the request
has no anti-CSRF token (`csrf::find_slot`) and the session cookie is not `SameSite=Strict|Lax` (tentative). With
`test_system`, confirm by sending it with a foreign `Origin` and `Referer`, and without the token where one exists:
accepted like the original makes it firm. Skip login and search forms.
Files: new `crates/bosun-active/src/forgery.rs`; `extra.rs::whole`. Real case: DVWA `/vulnerabilities/csrf/`;
safe: `impossible`.

### Task 2: NoSQL injection (`active-nosqli`, CWE 943)
Query and form points: `name[$ne]=<random>` against `name[$eq]=<random>`; JSON points: replace the value with
`{"$ne": <random>}` and `{"$eq": <random>}`; error signatures for MongoDB. Report when `$ne` and `$eq` differ in
the direction an operator would, twice. Time-based (`$where` sleep) only at high strength.
Files: `injection.rs`, `points.rs`. Real case: to be found in Juice Shop's challenge list (NoSQL category).

### Task 3: Code injection and remote file inclusion (`active-code-injection` CWE 94, `active-rfi` CWE 98)
Code: per language (PHP, Python, JavaScript, Ruby) an expression whose result is a product of two random numbers
that the request does not contain, with and without quote breakouts; two products must appear. Skip when SSTI
already reported the point. RFI: `data://text/plain,<marker>` and, with OAST, an `http://` callback.
Files: `checks.rs`, `oast.rs`. Real case: DVWA `fi` at low (`data://` depends on `allow_url_include`: read the
image's config first).

### Task 4: Discovery as a scan stage
`bosun scan --discover` and a checkbox; on by default with `--test-system`. After the crawl, run
`bosun_discover::discover_with_session` on each directory the crawl saw, bounded (depth 1, 2,000 requests per host,
the scan's rate), and add hits as targets. Hits for backup and config files are findings (`exposed-file`, WP-93).
Wordlist: a public one (for example from SecLists; read its licence first) beside `words.rs`.
Files: `crates/bosun-api/src/targets.rs`, `discover.rs`, `scan_cmd.rs`. Interface: `ScanStartBody.discover: bool`.

### Task 5: SSRF where the callback cannot be reached
Keep `active-ssrf-oast`. Add to the bench a local OAST server so SSRF and blind checks are measured at all, and
have a scan without `--oast` say in its summary which checks did not run.
Files: `bench/compose.yaml`, `bench/run.py`, `crates/bosun/src/scan_cmd.rs`.

### Task 6: Login weaknesses — approve the limits first
Only with `test_system` or when named. Needs a login form (from the crawl or `session`).
- `active-default-credentials` (CWE 1392): at most 5 well-known pairs; success is the login's own success rule.
- `active-user-enumeration` (CWE 204): the scan's user name against a made-up one, both with a wrong password,
  twice each; report a stable difference in status, length or message.
- `active-no-lockout` (CWE 307): 10 wrong passwords for the **second** account only (`access.other_session`);
  report when the 11th answer is like the first. Without a second account it does not run.
Files: new `crates/bosun-active/src/login_checks.rs`; `bosun-auth` for the form. Real case: DVWA `brute`.

### Task 7: Measure and document
Bench run, baseline, `docs/benchmarks.md`, `docs/owasp-top10.md`, `scripts/preflight.sh --full`, one full OWASP
Benchmark run (last: 554/1415, 0 false positives): no new false positive.
