# Scanner analysis, 2026-12-22

Code measured: PR #125 (`wp-72-dvwa-gaps`) against ZAP stable, on local containers, one run each.

## How well it works

| Target | Bosun found / time | ZAP found / time |
|---|---|---|
| VAmPI | 1/1, 7 s | 0/1, 90 s |
| DVWA low | 7/8, 158 s | 7/8, 672 s |
| DVWA high | 6/8, 260 s | 3/8, 258 s |
| Juice Shop (browser) | 3/4, 151 s | 0/4, 320 s |
| WebGoat (browser) | 0/8, 1130 s | 0/8, 143 s |
| DVWA impossible (nothing to find) | 0 false, 1758 s | 0 false, 294 s |
| Gitea (nothing to find) | 0 false, 12 s | 0 false, 197 s |

OWASP Benchmark (Bosun only): 554 of 1415, 0 false positives on safe cases, 1.45 million requests.

| Class | Found / real |
|---|---|
| SQL injection | 207 / 272 |
| Cross-site scripting | 137 / 246 |
| Path traversal | 101 / 133 |
| Command injection | 79 / 126 |
| LDAP injection | 18 / 27 (24 with the fix below) |
| XPath injection | 12 / 15 (13 with the fix below) |
| Weak random, crypto, hash, trust boundary, secure cookie | 0 / 596 |

## Fixed today (local, not pushed)

- Checkboxes and dropdowns got no LDAP or XPath probe at all (7 OWASP cases lost). On `wp-72-dvwa-gaps`.
- The web UI scanned bare URLs only; upload forms were never scanned; two forms on one address were merged;
  imported XML lost its content type. On `scan-target-building`.

## Open problems, in the order I would take them

1. **Injection recall.** 265 injection cases on the OWASP Benchmark are still missed, most in XSS (109) and SQL
   injection (65). Root causes not yet sampled.
2. **Request cost.** The OWASP run sends about 2.4 times the requests of 2026-12-15. Not explained. Boolean SQL
   injection, path traversal and command injection are the largest users.
3. **WebGoat is unreliable.** Its SQL injection cases are found in some runs only (documented; 0/3 in one gate run
   today, 2/3 in the next). XSS, XXE, path traversal and deserialization cases were not found in the full run.
4. **DVWA impossible takes six times as long as ZAP.** 30% of requests are anti-forgery token refreshes. The app's
   random delay on a failed sign-in is a likely cause of the time; not confirmed.
5. **No automatic recall gate.** The bench workflow is manual, which is how the seven cases were lost unnoticed.
6. **Coverage that is off or thin.** Stored XSS and file upload checks are off by default; time-based SQL injection
   covers few databases; command injection lacks quote-breaking and newline payloads.
7. **Untested claims.** 24 checks have no truth case in the bench and 9 classes have no real case.
8. **Scan parity, slice 2.** Command line and UI still have different crawl defaults (3/200 and 5/1000).
9. The bench passes `--post-forms --ignore-robots`; a plain scan may find less than the figures show.
