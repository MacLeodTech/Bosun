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

## Status (2026-12-22, evening)

| Item | State | Commit |
|---|---|---|
| 1 | Done. The gate runs on pull requests only (no weekly run). It has not run on GitHub yet: nothing is pushed | `87614f0`, `74342da` |
| 2 | Done. Passive findings are part of `bosun scan` by default (`--no-passive`) | `5014427` |
| 3 | Done. `session_ended` warning; a crawled form's page goes with its target. The exit code is unchanged | `dcab6bb` |
| 4 | Started. Causes below; parameter names and a decoded `Referer` are injected | see `git log` |
| 5 to 10 | Not started. 8, 9 and 10 need a design approved first | |

### Item 4: what the OWASP Benchmark misses (253 of the injection cases, from the 2026-12-22 full run)

| Input the missed case reads | Misses | State |
|---|---|---|
| A parameter's name | 97 | The engine injects names now. These pages only send the name from a script when a button is clicked, so the static crawl used by the bench does not see the request. Not yet tried with `--browser` |
| `Referer`, decoded and printed (XSS) | 56 | Fixed in testbed; not yet measured on the Benchmark |
| A header's name (path traversal) | 14 | Left: a header name cannot hold `/` |
| A cookie (command injection) | 11 | Open. A cookie with a space is dropped by the server; sending it percent-encoded passes the unit test but found 0 of 11 on the Benchmark |
| Other | 75 | No single cause seen |

Parameter-name points add units for every query and form field; the request cost has not been measured.

