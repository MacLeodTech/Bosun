# Scanner benchmarks

Bosun and OWASP ZAP are run against the same deliberately vulnerable applications, in local containers, and compared on
detection rate, false positives, scan time and peak memory. The harness is in `bench/` (WP-72). This page is the method
and the results table. **Every number below was measured by running the harness; nothing is estimated. Two targets were not run (see Results).**

## Targets

| Target | Image | Notes |
|---|---|---|
| OWASP Juice Shop | `bkimminich/juice-shop` | single-page app with a REST API; ground truth from the project's challenge list |
| DVWA | `ghcr.io/digininja/dvwa` + MariaDB | the harness creates the database, signs in as admin and sets the security level to low |
| WebGoat | `webgoat/webgoat` | the harness registers a user and signs in; the lessons are AJAX-loaded, so link crawlers barely reach them |
| Juice Shop API | the same `bkimminich/juice-shop` | one signed-in API call (`juice-shop-api`), scanned as it is with a bearer token: measures the token checks, not the crawl |
| VAmPI | `erev0s/vampi` | API only: scanned from its OpenAPI file (`bosun scan --import`) |
| OWASP Benchmark | built from source by `bench/benchmark/Dockerfile` | thousands of test cases with an expected-results CSV, so it scores without hand-made truth |

crAPI (named in the roadmap) is a multi-container stack with its own JWT sign-in and is not wired in.

## Method

- Everything runs on one Docker network (`bosun-bench`). Targets are published on `127.0.0.1` only. Nothing public is
  scanned: the target URLs in `bench/targets.json` are container names on that network.
- One scan per tool per target, on a fresh target container (`compose up`, scan, `compose down -v`).
- **Bosun:** the `bosun:local` image (`scripts/bosun.sh container`) running `bosun scan <url> --allow-private
  --post-forms --ignore-robots --fail-on none --sarif /out/bosun.sarif --json /out/bosun.json --trace /out/trace.json`. `--trace` lists the pages, script calls and form actions the crawl saw and the targets it handed to the scan; with it the run reports, per truth case, whether the scan tested it, only reached it, only saw a script call to it, or missed it (`reach.json`), and recall against `bench/truth/expected/<target>.json` (found, missed, unstable, new; `bench/run.py baseline` writes those files from a run). API targets use `--import` with the target's OpenAPI
  file. Signed-in targets pass the session as `-H Cookie: ...` and `--exclude logout` (so the crawl does not end its own session). `--post-forms` sends forms that can change data and `--ignore-robots` crawls what `robots.txt` disallows; a plain `bosun scan` does neither, so it may test less than these figures show. Default strength; `--max-requests` comes from `BENCH_MAX_REQUESTS` (default 0, no limit).
- **ZAP:** `ghcr.io/zaproxy/zaproxy:stable` running `zap-full-scan.py -I -m 10 -J zap.json`: spider, passive and active
  scan, ten minutes of spidering at most. Its alerts are read from the JSON report. Signed-in targets get the same cookie from a ZAP replacer rule and a global exclusion of the logout URL. API targets (VAmPI) use `zap-api-scan.py` on the OpenAPI file, with its (empty) `servers` filled in.
- **Classes.** Findings are put into vulnerability classes (SQL injection, XSS, command injection and so on) in
  `bench/classes.json`: ZAP by CWE id, Bosun by rule id. A finding with no class never counts as a detection (it is
  counted in "findings"). A class a scanner has no check for is a miss, not an exclusion. Edit the file when a check is
  added, and say so in the results.
- **Detection rate** = real issues in the ground truth that have a finding of the same class on the same URL path, over
  all real issues. **False positives** = decoy or fixed cases in the truth (`safe`) that have a finding of that class,
  and as a rate over all such cases. Targets with no `safe` entries give no false-positive figure. Findings outside the
  truth are neither hits nor false positives; they are only counted.
- **Scan time** is wall-clock from container start to exit, including the crawl. **Peak memory** is the highest
  the container's cgroup `memory.peak` (so it includes page cache), polled four times a second. **Peak process
  memory** is the highest `anon` in the cgroup's `memory.stat` over those polls: what the scanner's processes hold,
  without page cache. The two differ a lot for Bosun, whose scan writes every exchange to a database on the
  container's disk: the cache grows with the requests sent, the process stays near 100 MB.
- **Ground truth** is in `bench/truth/<target>.json` (`vulns` and `safe`, each with `class` and `path`), written from each
  project's own documentation (challenge list, module list, README), not from either scanner's output. The Benchmark's
  truth is read from its own `expectedresults` CSV at run time. Only issues with a class in `classes.json` are listed
  (the file's `source` says what was left out). **None of the four hand-made files has a `safe` list, so no
  false-positive rate is computed for them**: the figure is n/a, not zero. Only the Benchmark would give one.
- The images' digests, the date and the Bosun commit go with every published run. Tags are `latest`; pin digests when
  repeating a comparison.

Known limits: one run per cell (no variance); scanners are not tuned; the truth lists are small (1 to 8 cases), so a
rate moves a lot with one case; a case counts when a finding of the right class is on a URL containing the path, so a
scanner that finds the issue under another path is scored a miss; the truth was written by one person from memory of the
project documentation and each path was only partly checked against the running app; both scanners were run once at
default settings with no browser, so what a single-page app or an AJAX-loaded lesson shows is not reached by either.

## Running it

```sh
scripts/bosun.sh container                              # builds bosun:local
python3 bench/run.py run --targets juice-shop,vampi     # all targets by default; images are pulled on first use
python3 bench/run.py score                              # re-score saved output after editing truth or classes.json
python3 bench/run.py gate                               # exit 1 if an expected case was lost or a target did not run
python3 bench/run.py down                               # stop every target
python3 -m unittest bench/test_bench.py                 # the scoring code, no Docker needed
python3 bench/run.py coverage                           # what the truth files measure, and what nothing measures
```

Output goes to `bench/results/` (git-ignored): `results.json`, `results.md`, and each scanner's raw report per target.
The manual `bench` workflow (`.github/workflows/bench.yml`) does the same on a GitHub-hosted runner and uploads the
folder. The Benchmark build and the full images are large; expect gigabytes of pulls and runs of hours.

The same workflow gates recall, Bosun only: a pull request that touches the scanner runs `vampi`, `dvwa` and
`juice-shop-browser` and `juice-shop-api`. A lost expected case fails the job. `webgoat-browser` is not gated (its cases are found in some
runs and not others), and nor is the OWASP Benchmark (too slow): run it by hand after changing a check.

## Results

Run on 2026-12-09 on one 12-core Linux host (Docker 29.8), Bosun 0.4.0 plus the `--ignore-robots` and `--exclude`
scan options added in this work (Ubuntu 24.04 image with the release binary), ZAP 2.17.0
(`ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af`, tag `stable`),
targets at `latest`: Juice Shop `sha256:4ad6595d7d21...`, DVWA `sha256:61167ec23fbf...` with `mariadb:11`
`sha256:f9c8e1499321...`, WebGoat `sha256:95c23e70502d...`, VAmPI `sha256:0a5a224b6e14...`. One run each, in order, on an
otherwise busy shared host (the times are indicative, not exact). The raw reports are not committed.

| Target | Tool | Detection rate | False positives | Findings | Time (s) | Peak memory (MiB) |
|---|---|---|---|---|---|---|
| Juice Shop | Bosun | 0/4 (0%) | n/a | 0 | 0.6 | 45 |
| Juice Shop | ZAP | 0/4 (0%) | n/a | 80 | 360 | 1912 |
| DVWA (signed in, low) | Bosun | 7/8 (87.5%) | n/a | 11 | 37 | 207 |
| DVWA (signed in, low) | ZAP | 7/8 (87.5%) | n/a | 239 | 468 | 1886 |
| WebGoat (signed in) | Bosun | 0/8 (0%) | n/a | 1 | 0.6 | 32 |
| WebGoat (signed in) | ZAP | 0/8 (0%) | n/a | 22 | 128 | 1211 |
| VAmPI (OpenAPI) | Bosun | 1/1 (100%) | n/a | 3 | 1.9 | 44 |
| VAmPI (OpenAPI) | ZAP | 0/1 (0%) | n/a | 63 | 44 | 1355 |
| OWASP Benchmark | Bosun | 561/1415 (39.6%) | 0/1325 (0%) | 744 | 758 | 3958 (process 121) |
| OWASP Benchmark | ZAP | not run | not run | not run | not run | not run |
| crAPI | both | not run | not run | not run | not run | not run |

What the numbers say, and do not say:

- **OWASP Benchmark (Bosun only, 2026-12-15):** 561 of 1,415 real vulnerabilities found (39.6%) and none of the 1,325 safe
  cases flagged. Up from 482 (34.1%) and 401 (28.3%) earlier the same day, 264 (18.7%) on 2026-12-14 and 86 (6.1%) on
  2026-12-11 (cut short by a 200,000-request limit per batch). By category (found/real): SQL injection 207/272, reflected
  XSS 137/246, command injection 79/126, LDAP injection 24/27, XPath injection 13/15, path traversal 101/133. Gain in
  this run: a path traversal check for pages that open or test a file and print nothing of it. It sends a traversal to
  `/dev/null` (which any Unix system opens, for reading or writing, without effect) and one to a path below it (which
  none can open), twice each, and reports a difference that holds each time. It rests on how such pages behave, not on
  the Benchmark's text, and it found 79 more cases with no false positive in 135 safe ones. The 32 path misses are
  25 that read a parameter or header *name* as the path (a different insertion point: Bosun does not put payloads in
  names) and 7 that build `<input>/Test.txt` (no input can make that file exist, so no answer tells a traversal apart). Earlier gains: form
  fields tried as request headers, cookie names a form's text quotes sent as cookies, HTML entities decoded in the path
  traversal and SQL error checks, Java database errors recognised, and a boolean SQL check that no longer fails when the
  page echoes the executed query. About 560 cases (weak crypto, hashing, randomness, trust boundary, most cookie flags)
  are not detectable over HTTP, so the ceiling for any DAST scan is well under 100%. Cost: 758 s; the container peaked
  at 3.9 GiB but that is page cache from the scan's own database (about 600,000 exchanges), and the process peaked at
  121 MiB. The time is the extra requests of the header, cookie and path points. ZAP was not run on it.
- **Not run:** crAPI (not wired in). Until it runs, the Benchmark is the only target with a false-positive rate.
- **Juice Shop, WebGoat:** both tools score 0. Juice Shop is a single-page app: neither scanner runs JavaScript in this
  setup (Bosun's `scan` has no browser step; ZAP's full scan without the AJAX spider), so neither finds its API.
  WebGoat's lesson endpoints are not linked from crawlable pages. These zeros say the crawl reached nothing, not how well
  the checks work; they are a real limit of Bosun's headless `scan` against client-rendered sites.
- **DVWA:** Bosun found 7 of 8: SQL injection (both pages), command injection, reflected and stored XSS, path
  traversal (File Inclusion) and the open redirect. It missed only DOM XSS (`xss_d`), which is client-side and which a
  server-side scanner cannot see; ZAP missed the same one. Bosun took 37 seconds against ZAP's eight minutes and used
  about an eighth of the memory. ZAP also raised time-based command-injection alerts on many pages the module list does
  not mark as vulnerable, probably noise (there is no false-positive truth, so they are counted as findings only).
  Bosun also reported SQL injection on `/vulnerabilities/brute/` and reflected XSS on `/vulnerabilities/csp/`, which are
  outside the truth, as are its session findings.
- **VAmPI:** Bosun found the SQL injection in `/users/v1/{username}` (boolean-based); ZAP, given the same OpenAPI
  file, did not. Bosun also reported reflected XSS on JSON responses of that API; with no `safe` entries this is not
  scored, but it is probably not exploitable.
- **Cost:** Bosun used 32 to 207 MiB and seconds; ZAP used 1.2 to 1.9 GiB and 1 to 8 minutes. Part of the time gap
  is the checks Bosun does not run.

Findings from the harness's first live run, fixed in this work: the first signed-in DVWA scan found nothing because
Bosun's crawl obeyed DVWA's `Disallow: /` and then logged itself out (new `bosun scan --ignore-robots` and
`--exclude TEXT`); `memory.peak` replaced `docker stats`, which read 0 for scans under a second; a login that raced the
database start is retried and verified; stale reports from an earlier run are deleted; a failed target no longer
discards the others' results; ZAP is given the API definition for API targets.

**Update, 2026-12-11:** the first DVWA run scored Bosun 3/8 because the crawler skipped forms with `action="#"` (fixed;
see `docs/releases.md`). The DVWA and VAmPI rows above were re-run through the harness after the fix. The Juice Shop and
WebGoat rows are from the earlier run and are unchanged by it.

## Security levels, a clean application, and what the truth files cover

`dvwa-medium`, `dvwa-high` and `dvwa-impossible` run the same DVWA container with the `security` cookie set to that
level. Their truth was read from the image's own source (`vulnerabilities/*/source/<level>.php`), not from memory:
medium and high still have every module exploitable (a `<script>` strip, a `../` strip, an `info.php` substring check,
a `file*` prefix check, a bare `|`), and impossible has none, so any finding there is a false positive. A truth entry
can carry `reachable: false` (client-side DOM XSS, a flow set up through another page or a JavaScript popup): it counts
against the detection rate, as it would for a user, and the harness also prints the rate over the reachable cases, so a
gap in the scanner shows apart from a gap in the method.

`dvwa-impossible-quick` is the same scan without the brute-force page, and runs only when named. That page pauses 2 to
4 seconds after every wrong password, and PHP answers one request of a session at a time, so the injection attempts on
its sign-in form are most of the hardened run's time. Its safe case is left out of the score, not counted as clean.
Run the full `dvwa-impossible` before a release, and when a change touches sign-in forms or how slow pages are judged.

There is no clean-application target. Gitea was one until 2026-12-23 and was removed as not worth its scan time, so
safe cases come from `dvwa-impossible` and the OWASP Benchmark.

`python3 bench/run.py coverage` lists the real and safe cases per class and target, the classes with no truth at all,
and the checks no class maps to (so nothing measures them against a real application). The test-side counterpart is
`crates/bosun-active/tests/coverage.rs`: every check names a test that finds it against a planted target and one that
shows its safe twin quiet.

Every registered check maps to a class except `active-custom-yaml` (it runs the project's own checks) and
`active-timing-hint` (a hint, never a finding). Mapping is not measuring: these classes still have no real case in any
truth file, so only the testbed covers them: cache, cors, crlf, graphql, hostheader, oauth, protopollution, race,
rebinding, smuggling, ssrf, ssti, tls (ldapi, xpathi, trustbound, weakrand, hash and crypto have none outside the
Benchmark).

**2026-12-23, the new cases, one run:** DVWA low finds file upload and both session cookie cases, and impossible flags
neither safe case; the Juice Shop unsigned token is found. Medium and high miss file upload (medium needs an image
`Content-Type` on the script file, which the check does not send; high needs an image extension). Medium also misses
both SQL injection pages: `id` is a `<select>`, and the boolean and time checks skip fixed-choice fields
(`--no-prune` finds both).

**2026-12-15, Bosun only, run after the fixes below (Benchmark not re-run):** DVWA low 7/8 (all 7 reachable), high 5/8 (all
5 reachable at that point), impossible 0
false positives, Gitea 0 false positives in the scored classes. A later DVWA high run found 6/8 after the scan learned to post the popup's form
and test the cookie it sets (the two left are DOM XSS and a second-order SQL injection). The first DVWA runs of this round showed two
false-positive families that the scores could not (no truth for the classes): LDAP injection on every page (the
`PHPSESSID` cookie answers `*` and any invalid character alike and a well-formed unknown id differently) and path
traversal on a form field (the answer to the `/dev/null` probe was compared with one that had the word `null` blanked
out). DVWA low went from 44 findings to 14. Both have regression tests.

Repeat each release (roadmap, WP-72).

**2026-12-24, gap plans phase 1, one run each side** (`main` at `c12bd18` against the phase 1 branch, Bosun only):

| Target | Expected cases, before | after | Requests, before | after | Seconds, before | after |
|---|---|---|---|---|---|---|
| dvwa | 10 of 11 | 10 of 11 | 18,968 | 18,669 | 151 | 179 |
| dvwa-medium | 7 of 11 | 10 of 11 | 17,873 | 17,726 | 601 | 618 |
| dvwa-high | 7 of 11 | 8 of 11 | 24,660 | 24,870 | 899 | 844 |
| dvwa-impossible | 0 of 9 safe flagged | 0 of 9 | 28,626 | 28,649 | 2,267 | 2,230 |
| juice-shop-browser | 3 of 4 | 3 of 4 | 5,881 | 5,941 | 140 | 175 |
| juice-shop-api | 1 of 1 | 1 of 1 | 145 | 145 | 2 | 2 |
| vampi | 1 of 1 | 1 of 1 | 1,466 | 1,482 | 6 | 4 |

No case found before was lost. Medium gains both SQL injection pages (the `<select>`) and file upload; high gains
command injection, which is marked `flaky` because the change does not explain it. VAmPI also gains a weak JWT secret
finding, which no truth case covers. Still missed: DOM XSS on every level (these targets run without a browser),
high's second-order SQL injection and upload (needs an image extension), and Juice Shop's XXE.

Outside the listed safe cases, `dvwa-impossible` still reports XPath injection in the `security` cookie on
`/vulnerabilities/csp/`, before and after. That cookie selects DVWA's level, so this is a false positive. The
"before" run also reported path traversal there.

### Access control, gap plans phase 2 (2026-12-24)

The `access` class adds DVWA's authorisation-bypass page: a case at low, a safe case at impossible. The harness signs
in a second DVWA account and passes it as `--other-header`. One run each, Bosun only, against the phase 1 figures above:

| Target | Cases | Requests, before | after | Seconds, before | after |
|---|---|---|---|---|---|
| dvwa | 11 of 12 (the new access case found) | 18,669 | 18,869 | 179 | 140 |
| dvwa-impossible | 0 of 10 safe flagged | 28,649 | 28,563 | 2,230 | 2,197 |

The request counts are the scan's own; the visitor and second-account crawls come on top. On `dvwa-impossible` the
access checks sent 92 requests and reported four tentative `active-missing-auth` findings outside the listed cases:
`instructions.php` (twice) and `config/config.inc.php.dist`, which DVWA does serve without a login, and
`vulnerabilities/bac/log_viewer.php`, which answers 200 with an empty body (noise; not fixed).

### New checks, gap plans phase 3 (2026-12-26)

NoSQL, code injection and remote file inclusion, forged requests (CSRF), served backups and secrets, and three login
weaknesses. One run each, Bosun only:

| Target | Result | Requests, before | after | Seconds, before | after |
|---|---|---|---|---|---|
| OWASP Benchmark | 640 of 1,415 (before: 554), 0 safe flagged | 1,450,000 | 2,402,000 | 4,369 | 4,258 |
| dvwa | 13 of 14 (CSRF and the default password are the new cases) | 18,869 | 24,626 | 140 | 288 |
| dvwa-impossible | 0 safe flagged | 28,563 | 35,290 | 2,197 | 2,494 |
| dvwa-impossible-quick | 0 safe flagged | - | 33,142 | - | 623 |

The Benchmark run sends two thirds more requests; give it `BENCH_SCAN_TIMEOUT=10800`, as the default hour is not
enough. The only DVWA low miss is the DOM XSS page. The `dvwa` time after was measured while the test suite ran on the
same machine (170 s on a quiet one).

The first DVWA low run found 12 of 14: a probe that renamed one box of the change-password form made DVWA store an
empty password for `admin`, so the default password worked only if it was tried first. Every box of such a form now
gets a value of its own, and a full scan leaves the password as it was.

### DVWA with a real browser (2026-12-24)

`dvwa-browser` is DVWA at low, signed in, crawled with `--browser`. It found 9 of the 11 cases with 16,370 requests
in 280 s (the plain crawl of `dvwa`: 10 of 11, without the DOM XSS page in its count). The two misses:

- **DOM XSS (`xss_d`)**: `active-dom-xss` is opt-in, so a scan that does not name it never runs it, browser crawl or not.
- **Open redirect**: the browser crawl follows `source/low.php?redirect=...` and records only where it landed, so the
  `redirect` parameter is never tested. The plain crawl keeps the link.

## WebGoat, five runs (2026-12-21, `webgoat-browser`, Bosun at the `wp-72-dvwa-gaps` merge)

The truth path `SqlInjection/attack5a` was wrong (404 on the image); it is `assignment5a`. Five runs after the fix:

| Run | Seconds | Requests | Findings | Expected cases found (of the first two) |
|---|---|---|---|---|
| 1 | 329 | 64980 | 48 | 0 of 2 |
| 2 | 411 | 69016 | 73 | 0 of 2 |
| 3 | 645 | 65888 | 48 | 1 of 2, plus `assignment5a` |
| 4 | 323 | 67476 | 24 | 2 of 2, plus `assignment5a` |
| 5 | 643 | 65343 | 51 | 1 of 2 |

Each of the three SQL injection cases is found in some runs and not others, so all three are marked `flaky`. Making
this stable is the work of WP-106 to WP-108.

## Shared target building (2026-12-22)

The engine, not `bosun scan`, now turns a crawl into targets. One gate run on that code (`--tools bosun`):

| Target | Expected cases found | Requests | Seconds |
|---|---|---|---|
| vampi | 1 of 1 | 1,316 | 6 |
| dvwa | 7 of 7 | 12,775 | 151 |
| juice-shop-browser | 3 of 3 | 4,269 | 132 |
| webgoat-browser | 2 of 3 (1 unstable) | 67,252 | 657 |

The OWASP Benchmark has not been re-run on it.

## Gap plans, phase 4 (2026-12-26)

Image built after phase 4 and its follow-ups (the scan engine as merged; the browser work does not take part in these
targets).

| Target | Detection | False positives | Requests | Time (s) |
|---|---|---|---|---|
| OWASP Benchmark | 640/1415 (unchanged) | 0 | 2,428,924 | 4282 |
| DVWA low | 13/14 (unchanged; DOM XSS needs a browser) | n/a | 24,725 | 175 |
| DVWA impossible, quick | n/a | 0 | 32,902 | 407 |

On DVWA low the finding count rose from 131 (phase 3) to 248, mostly `cleartext-credentials`, which reported every
address separately. It has since been changed to report once per site and reason; the run has not been repeated. The
browser work (clicks, message and referrer tracing) is not measured yet.

## Browser reach and tracing, partial (2026-12-26)

Before is `7102dd1` (no button clicks, no tracing); after is `9be18bb`, which also reports cleartext credentials once
per site. The run was stopped before it finished, and the machine was heavily loaded (load average about 17), so the
times are rough. All checks, browser crawl:

| Target | Detection, before / after | Findings | Requests | Time (s) |
|---|---|---|---|---|
| dvwa-browser | 9/11 / 9/11 | 248 / 148 | 22,355 / 22,606 | 253 / 437 |
| juice-shop-browser | 3/4 / 3/4 | 138 / 17 | 6,771 / 7,161 | 138 / 663 |

- The fall in findings is almost all `cleartext-credentials` (DVWA 103 to 2, Juice Shop 121 to 1).
- The button clicks added no newly detected case on either target.
- Juice Shop's browser crawl took about 10 minutes against 2, for 2 more calls seen (36 to 38). Each click reloads
  the page (up to 10 per page, 33 pages). The likely cause, not yet confirmed, is that the same toolbar buttons are
  clicked again on every page.
- Juice Shop reported one boolean SQL injection finding after, two before. Not looked into.
- With `--check active-dom-xss` only, the before build found the DOM XSS page on DVWA and no case on Juice Shop (none
  of its cases is DOM XSS; the report shows 0 requests, not looked into). The after half did not run, so the message
  and referrer tracing is still unmeasured. The click-driven Benchmark cases were not set up.

