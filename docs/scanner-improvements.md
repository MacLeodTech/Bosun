# Scanner improvements: order of work (2026-12-22)

Ten areas, in the order to take them: first what protects and measures the rest, then misses in checks that exist,
then new capability. Sizes are relative (S, M, L). Each item gets a test that fails without it, and a check against
real application behaviour, never one shaped to a benchmark page.

| Order | Item | Size | Done when |
|---|---|---|---|
| 1 | Recall gate on every pull request that touches the scanner | S | A lost expected case fails the check |
| 2 | Score what is already detected (insecure cookie has no rule mapped in the bench) | S | The class is scored from real findings, or shown to be a real miss |
| 3 | Notice a lost session without a logged-out rule; pass a form's page on to the scan | M | A scan that is signed out says so |
| 4 | Sample the 265 missed injection cases; add command injection payloads that break out of quotes and use new lines | M | Causes written down; recall up with no new false positive |
| 5 | Time-based SQL injection for more databases | M | Testbed cases per database |
| 6 | One clear switch for checks that change data ("this is a test system") | S | Stored XSS and upload checks run when it is on, audited |
| 7 | A truth case for each of the checks that has none | L | `python3 bench/run.py coverage` shows no untested check |
| 8 | Access control: scan with two logins and compare what each reaches | L | Design approved first |
| 9 | APIs: full OpenAPI/GraphQL import, page tokens, WebSocket messages (WP-108) | L | Design approved first |
| 10 | DOM issues and signed-in single-page apps (WP-109, WP-110) | L | Design approved first |

## Status (2026-12-23)

| Item | State | Commit |
|---|---|---|
| 1 | Done. The gate runs on pull requests only (no weekly run). It has not run on GitHub yet: nothing is pushed | `87614f0`, `74342da` |
| 2 | Done. Passive findings are part of `bosun scan` by default (`--no-passive`) | `5014427` |
| 3 | Done. `session_ended` warning; a crawled form's page goes with its target. The exit code is unchanged | `dcab6bb` |
| 4 | Mostly done: causes written down and measured (below); more command injection payloads | see `git log` |
| 5 | Done. PostgreSQL without a second statement, SQL Server on numbers, Oracle and double-quoted MySQL; six more requests per point that does not delay. PostgreSQL and MariaDB statements checked on real servers, SQL Server and Oracle not. SQLite has no sleep and is left to the other checks | see `git log` |
| 6 | Done. `--test-system` / `test_system` / the Scans panel's checkbox; in the scan's audit entry. On DVWA it adds stored XSS and file upload. It exposed a bug: a crawled form was sent with every button, which pressed Clear on DVWA's guest book (fixed for all scans) | see `git log` |
| 7 | Done as written: `coverage` maps every check that can have a case. 19 classes still have no real-application case (`docs/benchmarks.md`). New cases: DVWA upload and session cookies, a Juice Shop unsigned token. Found and not fixed: DOM XSS and desync browser checks get no `-H` session; a hash-route parameter is not a DOM XSS source; boolean and time SQL injection skip `<select>` fields; the upload check sends no image `Content-Type`; the weak JWT secret list has 20 entries | see `git log` |
| 8 to 10 | Not started. All need a design approved first | |

### Item 4: what the OWASP Benchmark misses (253 of the injection cases, from the 2026-12-22 full run)

| Input the missed case reads | Misses | State (measured 2026-12-23) |
|---|---|---|
| A parameter's name | 97 | The engine injects names, but these cases stay missed: the page builds the request in a script on a click of an ordinary button. The static crawl never sees it and the browser crawl does not click that button (WP-109) |
| `Referer`, decoded and printed (XSS) | 56 | 49 found, 0 of 31 safe cases flagged. The other 7 cut or overwrite the input's last character, which clips the probe |
| A header's name (path traversal) | 14 | Left: a header name cannot hold `/` |
| A cookie (command injection) | 11 | 8 found, 0 of 8 safe cases flagged. The other 3 only put the cookie in an environment variable |
| Other | 75 | No single cause seen; command injection has three new payload shapes, not yet measured on these |

Parameter-name points cost about 15% more requests on four Benchmark form pages (466 to 540, 384 to 434, 526 to 606;
a cookie-only page did not change). Not measured on a whole run.

Found while measuring, and fixed: the browser crawl always verified certificates, so `--browser` could not crawl a
site with a self-signed one. It now verifies only with `verify_tls`, as scans do.

## Gap plans, phase 1 (2026-12-24)

Built: the five things item 7 found and did not fix (browser checks signed in, hash-route parameters, `<select>`
fields, image `Content-Type` on uploads, a public JWT secret list). Figures are in `docs/benchmarks.md`.

Found and not fixed:

- XPath injection reported in the `security` cookie on DVWA impossible (a false positive, older than phase 1).
- No browser-mode DVWA target, so its DOM XSS case is not measured. Next after phase 1.
- No planted testbed case or safe twin for SQL injection in a `<select>`.
- The choice-point count can be low when a select is also inert.
- The upload retry also runs after a success that does not name the file, which can store a second copy.

## Gap plans, phase 3 (2026-12-26)

Built: NoSQL, code injection and remote file inclusion checks, CSRF, a discovery stage with served backups and
secrets, and login weaknesses (default passwords, user names that can be told apart, no lockout). Figures are in
`docs/benchmarks.md`.

Found and not fixed:

- CSRF token names such as `sesskey`, `form_key` and `wpEditToken` are not recognised.
- "No lockout" is reported as firm, though a silent lock looks the same.
- `thumbs.db` counts as an exposed database, and `.env.sample` and `.env.dist` as secrets.
- `--check active-exposed-file` does nothing without `--discover` or `--test-system`.
- A command-line scan signed in by a pasted cookie cannot know the account's name, so it still tries `admin`.
- The bench has no callback server, so the out-of-band checks are not measured.

Next, before phase 4: spend requests where there is a sign of a flaw. A measurement of which attempt first gives a
sign for each flaw found today comes first, then a design.
