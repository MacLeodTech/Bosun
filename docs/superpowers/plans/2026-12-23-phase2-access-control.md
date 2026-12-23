# Phase 2: Access Control in a Scan, Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A signed-in scan reports pages that need no login, and, given a second account, pages another user can reach.

**Architecture:** The CLI and UI crawl as visitor and second account as well. `bosun-api` subtracts what each could
reach from the scan's targets and replays the rest through the existing matrix (`bosun_auth::matrix::run`) after the
active checks, emitting ordinary scan findings.

**Spec:** `docs/superpowers/specs/2026-12-23-scanner-gaps-design.md` ("Access control design"): approved 2026-12-23.

## Global Constraints
- Phase 1 is merged into this branch first.
- Every request goes through `bosun_scope::Gate::check`; API handlers keep `caller.require(Role::Tester)`.
- GET and HEAD only; POST, PUT, PATCH with `test_system`; DELETE never.
- The second account's credentials are never stored in the scan queue in clear text and never logged.
- Audit entry names that access checks ran and with how many identities. Update `docs/threat-model.md`.

## Review Focus
1. A public site scanned with a login: no finding for pages a visitor can see.
2. B's session dies mid-crawl: cross-user test skipped with a warning, not a flood of findings.
3. A soft-404 or generic "welcome" page answered to anyone: no finding.
4. URLs with per-session tokens in the query make A's and V's URLs differ: compare by shape, not by string.
5. A replayed request that signs A out: logout links excluded.

---

### Task 1: Which requests are private

**Files:** Create: `crates/bosun-api/src/access.rs`; Modify: `crates/bosun-api/src/lib.rs` (`mod access`)

**Interfaces (produces):**
```rust
pub(crate) struct Candidates { pub no_login: Vec<ScanTarget>, pub other_user: Vec<ScanTarget>, pub skipped: Vec<String> }
pub(crate) fn candidates(a: &[ScanTarget], visitor: &[ScanTarget], b: Option<&[ScanTarget]>, test_system: bool) -> Candidates
```
A request's key is method, URL path, and sorted query names with their values, except values of token-named fields
(`bosun_active`'s `csrf::is_token_name`, made `pub`).

- [ ] Tests: A−V goes to `no_login`; A−V−B to `other_user`; `b = None` leaves `other_user` empty; a `csrf` query
  value does not make two URLs differ; static extensions are dropped; `DELETE` is never a candidate; `POST` only
  with `test_system`; at most `bosun_auth::MAX_PROBES`, the rest named in `skipped`.
- [ ] Run (FAIL), implement, run (PASS), commit.

### Task 2: Replay, compare, and drop generic pages

**Files:** Modify: `crates/bosun-api/src/access.rs`; Modify: `crates/bosun-auth/src/matrix.rs` (return exchanges)

**Interfaces (produces):**
```rust
pub(crate) async fn check(st: &AppState, c: &Candidates, a: &[(String,String)], b: Option<&[(String,String)]>,
    marker: Option<&str>, verify_tls: bool) -> Vec<bosun_active::Finding>
```
Checks `active-missing-auth` (CWE 306, High) and `active-broken-access` (CWE 639, High).
`bosun_auth::Cell` gains `#[serde(skip)] pub exchange: Option<bosun_http::Exchange>` so both sides are stored as flows.

- [ ] Testbed first (`crates/bosun-testbed/src/auth.rs`). It already plants `/app/orders/{id}` (any signed-in user;
  `alice` owns 1 and 2) with `/app/orders-safe/{id}`, and `/app/admin/users` with `/app/admin-safe/users`. Add
  `/app/report` readable with no login (planted, linked only from `/app`), `/app/report-safe`, and `/app/help`,
  public and linked from the public home page.
- [ ] Tests in `crates/bosun-api/tests/access.rs`: `/app/orders/1` and `/app/report` are found with the right check id
  and two flows each; safe twins, `/app/help` and a path that answers any id with the same page are not. Confidence is
  `Firm` when the body holds `marker`, else `Tentative`.
- [ ] Generic-page rule: before reporting, request the same path with a made-up last id segment or parameter value
  as the other identity; if that answer is also at least 90% alike, drop the finding.
- [ ] Run (FAIL), implement, run (PASS), commit.

### Task 3: Scan API

**Files:** Modify: `crates/bosun-api/src/scan.rs` (`ScanStartBody`, `build`, `run`), `crates/bosun-api/src/targets.rs`
(`resolve`), `crates/bosun-active/src/lib.rs` (`CHECKS`, `OPT_IN` not used), `crates/bosun-active/tests/coverage.rs`

**Interfaces (produces):**
```rust
pub struct AccessSpec {
    pub visitor_crawl: u64,
    pub other_crawl: Option<u64>,
    pub other_headers: Vec<String>,                                  // `Name: value`
    pub other_session: Option<crate::sessionspec::SessionSpec>,
    pub owner_marker: Option<String>,
}
// ScanStartBody: #[serde(default)] pub access: Option<AccessSpec>
```
- [ ] Tests: `access` without `from_crawl` or without scan credentials is a 400 that says which is missing;
  `other_crawl` without `other_headers` or `other_session` is a 400; a truncated or session-lost `other_crawl`
  skips the cross-user test with a warning in the result; a run is recorded in the audit entry; a restored queued
  scan never holds `other_headers` in clear (follow how `headers` are stored; if in clear, stop and ask).
- [ ] Access checks run after the active checks and before browser checks, and obey stop and pause.
- [ ] Run (FAIL), implement, run (PASS), regenerate the OpenAPI schema the way the repo does, commit.

### Task 4: CLI

**Files:** Modify: `crates/bosun/src/scan_cmd.rs`; `docs/scan-cli.md`

Flags: `--other-header "Name: value"` (repeatable), `--owner-marker <TEXT>`, `--no-access-checks`. With `-H` or a
login, access checks are on: the CLI crawls as visitor (and as B) with the same crawl options, then starts the scan
with `access`.
- [ ] Tests (CLI test against the testbed): with `-H` only, `active-missing-auth` is reported and
  `active-broken-access` is not; with `--other-header` both; with no credentials, or `--no-access-checks`, no extra
  crawl happens. Summary line says what ran.
- [ ] Run (FAIL), implement, run (PASS), commit.

### Task 5: Web UI

**Files:** Modify: the Scans panel start form (`web/src/lib/`, find with `grep -rn test_system web/src`); `e2e/tests/`
- [ ] "Access checks" group: checkbox (on when the form has credentials), second account (header or saved login
  macro), owner marker. It starts the visitor and second crawls before the scan.
- [ ] `npm run check`, `npm run build`, one Playwright case finding both planted paths; commit.

### Task 6: Real applications

**Files:** `bench/run.py`, `bench/targets.json`, `bench/classes.json` (class `access`: CWE 284, 306, 639),
`bench/truth/`

- [ ] A target may name `"second_login"`; `run.py` passes `--other-header`.
- [ ] Cases from each project's own documentation: VAmPI's book-by-title (another user's secret) with its two
  seeded users; Juice Shop's "view basket" (`/rest/basket/{id}`). Read the VAmPI and Juice Shop sources first and
  record a safe case where the fixed mode or an owner check exists.
- [ ] Run, record requests and time added, baseline, `docs/benchmarks.md`, `scripts/preflight.sh --full`, commit.
