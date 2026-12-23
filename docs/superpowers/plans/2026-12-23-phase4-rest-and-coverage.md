# Phase 4: Smaller Gaps and the Coverage Page, Plan

**Spec:** `docs/superpowers/specs/2026-12-23-scanner-gaps-design.md`. Same per-task rules as phase 3. Test steps are
written when each task starts. Do Task 1 first: it keeps the rest honest.

## Task 1: Coverage page
`docs/wstg-coverage.md`: one row per test in the OWASP testing guide (use the stable 4.2 ids; note where the
development list adds items): check ids, or "manual", or "out of scope" with the reason, or "planned (task)".
A test in `crates/bosun-active/tests/coverage.rs` fails when a registered check id appears nowhere on the page.

## Tasks 2 to 8

| # | Task | Kind | Where | Note |
|---|---|---|---|---|
| 2 | Exposed source maps and package files; tokens in browser storage; reverse tabnabbing; risky `postMessage` handlers | passive rules; the last two from the browser crawl | `bosun-checks`, `bosun-browser` | `postMessage` taint is phase 5 |
| 3 | Insecure HTTP methods, default consoles, exposed metrics endpoints | one request per host or path | `bosun-active` (WP-93) | safe methods only; never `PUT` or `DELETE` a real path |
| 4 | SSI, expression language, XSLT injection | point checks | `checks.rs` (WP-94) | |
| 5 | Parameter pollution; mass assignment | point and body checks | `injection.rs` | mass assignment changes data: `test_system` only |
| 6 | Mail header and CSV formula injection | point checks | `checks.rs` | CSV: only where the value comes back in a CSV download |
| 7 | Subdomain takeover, open cloud storage | from names and pages seen in scope | new module | needs DNS; never touch a host outside scope |
| 8 | Sensitive data over plain HTTP; predictable session ids in a scan | passive rule; reuse `bosun-sequencer` | `bosun-checks`, `bosun-api` | |

Finish: bench run, `docs/owasp-top10.md` brought up to date (it still names Gitea), preflight.
