# Scanner benchmarks

Bosun and OWASP ZAP are run against the same deliberately vulnerable applications, in local containers, and compared on
detection rate, false positives, scan time and peak memory. The harness is in `bench/` (WP-72). This page is the method
and the results table. **The table is empty until someone runs the harness; no number here is estimated.**

## Targets

| Target | Image | Notes |
|---|---|---|
| OWASP Juice Shop | `bkimminich/juice-shop` | single-page app with a REST API; ground truth from the project's challenge list |
| DVWA | `ghcr.io/digininja/dvwa` + MariaDB | needs the database created and a login (set the security level first); signed-in runs are WP-56 |
| WebGoat | `webgoat/webgoat` | lessons are behind a login |
| VAmPI | `erev0s/vampi` | API only: scanned from its OpenAPI file (`bosun scan --import`) |
| OWASP Benchmark | built from source by `bench/benchmark/Dockerfile` | thousands of test cases with an expected-results CSV, so it scores without hand-made truth |

crAPI (named in the roadmap) is a multi-container stack and is not wired in yet.

## Method

- Everything runs on one Docker network (`bosun-bench`). Targets are published on `127.0.0.1` only. Nothing public is
  scanned: the target URLs in `bench/targets.json` are container names on that network.
- One scan per tool per target, on a fresh target container (`compose up`, scan, `compose down -v`).
- **Bosun:** the `bosun:local` image (`scripts/bosun.sh container`) running `bosun scan <url> --allow-private
  --fail-on none --sarif /out/bosun.sarif --json /out/bosun.json`. API targets use `--import` with the target's OpenAPI
  file. Default strength; `--max-requests` comes from `BENCH_MAX_REQUESTS` (default 20000).
- **ZAP:** `ghcr.io/zaproxy/zaproxy:stable` running `zap-full-scan.py -I -m 10 -J zap.json`: spider, passive and active
  scan, ten minutes of spidering at most. Its alerts are read from the JSON report.
- **Classes.** Findings are put into vulnerability classes (SQL injection, XSS, command injection and so on) in
  `bench/classes.json`: ZAP by CWE id, Bosun by rule id. A finding with no class never counts as a detection (it is
  counted in "findings"). A class a scanner has no check for is a miss, not an exclusion. Edit the file when a check is
  added, and say so in the results.
- **Detection rate** = real issues in the ground truth that have a finding of the same class on the same URL path, over
  all real issues. **False positives** = decoy or fixed cases in the truth (`safe`) that have a finding of that class,
  and as a rate over all such cases. Targets with no `safe` entries give no false-positive figure. Findings outside the
  truth are neither hits nor false positives; they are only counted.
- **Scan time** is wall-clock from container start to exit, including the crawl. **Peak memory** is the highest
  `docker stats` reading of the scanner container, sampled once a second (so a spike under a second can be missed).
- **Ground truth** is in `bench/truth/<target>.json` (`vulns` and `safe`, each with `class` and `path`). The Benchmark's
  truth is read from its own `expectedresults` CSV at run time. For the other four it is **not yet filled in**: the
  files are empty and `status` is `unpopulated`, so those columns show `n/a`. Fill them in from each project's own
  documentation (not from either scanner's output) before publishing numbers for that target.
- The images' digests, the date and the Bosun commit go with every published run. Tags are `latest`; pin digests when
  repeating a comparison.

Known limits: one run per cell (no variance); scanners are not tuned; unsigned runs only, so what sits behind a login is
not reached (DVWA, WebGoat); the Benchmark is Java-only and its categories include several Bosun does not check
(weak crypto, hashing, randomness, LDAP, XPath, trust boundary), which count as misses.

## Running it

```sh
scripts/bosun.sh container                              # builds bosun:local
python3 bench/run.py run --targets juice-shop,vampi     # all targets by default; images are pulled on first use
python3 bench/run.py score                              # re-score saved output after editing truth or classes.json
python3 bench/run.py down                               # stop every target
python3 -m unittest bench/test_bench.py                 # the scoring code, no Docker needed
```

Output goes to `bench/results/` (git-ignored): `results.json`, `results.md`, and each scanner's raw report per target.
The manual `bench` workflow (`.github/workflows/bench.yml`) does the same on a GitHub-hosted runner and uploads the
folder. The Benchmark build and the full images are large; expect gigabytes of pulls and runs of hours.

## Results

Not run yet. After a run, paste `results.md` here with the date, the Bosun version and the image digests.

| Target | Tool | Detection rate | False positives | Time (s) | Peak memory (MiB) |
|---|---|---|---|---|---|
| Juice Shop | Bosun | not run | not run | not run | not run |
| Juice Shop | ZAP | not run | not run | not run | not run |
| DVWA | Bosun | not run | not run | not run | not run |
| DVWA | ZAP | not run | not run | not run | not run |
| WebGoat | Bosun | not run | not run | not run | not run |
| WebGoat | ZAP | not run | not run | not run | not run |
| VAmPI | Bosun | not run | not run | not run | not run |
| VAmPI | ZAP | not run | not run | not run | not run |
| OWASP Benchmark | Bosun | not run | not run | not run | not run |
| OWASP Benchmark | ZAP | not run | not run | not run | not run |

Repeat each release (roadmap, WP-72).
