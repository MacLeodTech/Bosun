# Closing the scanner's gaps: design

Status: **access control design approved by the owner, 2026-12-23**. Gap list: `docs/scanner-gaps-frameworks-2026-12-23.md`.

## Intent
Find more real flaws in a normal `bosun scan` and the Scans panel, and be able to say, item by item against the
OWASP Web Security Testing Guide, what is checked and what is not.

**Not goals:** copying a benchmark's pages; business-logic testing that needs the requirements; memory safety;
WebAssembly. **Anti-goals:** a scan that changes data, locks accounts or guesses passwords without being told to;
more findings that are noise.

## Decided by the owner (2026-12-23)
1. Access control: optional second login.
2. Password guessing and lockout checks: test systems only (or when the check is named).
3. Public wordlists may be added after a licence check.
4. Cover everything, in phases; later phases are detailed when designed.

## Phases

| Phase | Content | Roadmap | Plan | Ready to build |
|---|---|---|---|---|
| 1 | Five misses in existing checks | | `plans/2026-12-23-phase1-bug-fixes.md` | yes |
| 2 | Access control in a scan | WP-97 (part) | `plans/2026-12-23-phase2-access-control.md` | yes, after phase 1 |
| 3 | CSRF, NoSQL, code and file inclusion, discovery stage, login weaknesses | WP-94, 96, 97 | `plans/2026-12-23-phase3-new-checks.md` | tasks listed; CSRF and login rules to approve |
| 4 | Smaller gaps and the coverage page | WP-93, 94 | `plans/2026-12-23-phase4-rest-and-coverage.md` | tasks listed |
| 5 | Fuller API scanning; DOM taint and signed-in single-page apps | WP-108, 109, 110 | `plans/2026-12-23-phase5-api-and-spa.md` | no: design first |

Each phase is one branch and one review, stacked on the one before. Phases 3 and 4 do not depend on phase 2.

## Access control design (phase 2)

### Approaches considered
- **Replay everything signed out** (what the matrix does with no filter): cheap, but every public page is reported.
- **Guess which pages are private** from words in the URL or body: cheap, unreliable, shaped by guesses.
- **Crawl as each identity and compare what each can reach** (chosen): costs one or two extra crawls; what the
  application shows a visitor defines what is public, so nothing is guessed.

### How it works
- **A** is the scan's login, **B** an optional second account (preferably lower privilege), **V** a visitor.
- Crawl as A (already done), as V, and as B if given. Same start URL, same limits, same exclusions.
- Candidates for "no login needed": A's requests that V's crawl did not reach, replayed with no credentials.
- Candidates for "another user can reach it": A's requests that neither V's nor B's crawl reached, replayed as B.
- Compare with `bosun_auth::matrix::run`. A finding needs the owner's answer to be 2xx and the other's to have the
  same status and be at least 90% alike.
- **Confidence:** firm when the answer also holds a value from A's account (A's user name or e-mail address,
  given by `--owner-marker`, or found in the body of A's own pages only); otherwise tentative.
- **Skipped:** static assets, pages that answer the same for a made-up identifier (a generic page), logout.
- **Safety:** GET and HEAD only. With `--test-system`, also POST, PUT and PATCH. DELETE is never replayed.
- Each finding records both exchanges as flows, so it can be checked by hand.

### Limits, stated in the docs
A page that is private but linked from nowhere A visits is not tested. Content that is the same for every signed-in
user (a help page behind a login) is reported for "no login needed" if a visitor can fetch it, which is correct,
but never for "another user" because B's crawl reaches it too. A crawl of B that stops early can produce false
cross-user findings, so that test is skipped, with a warning, when B's crawl is truncated or lost its session.

## For every phase
- Each fix or check starts with a test that fails without it, a planted case in `bosun-testbed` and a safe twin.
- A new check is registered in `CHECKS`, `crates/bosun-active/tests/coverage.rs` and `bench/classes.json`, and has a
  real-application case where one exists. No check is shaped to a benchmark page.
- Request cost is measured before and after on the bench and written down.
