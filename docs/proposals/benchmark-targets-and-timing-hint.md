# WP-72 follow-ups: missing benchmark targets, and a response-timing hint

Status: proposal for the owner. Nothing here is built. Both parts follow one rule: a check rests on how a real
application behaves, never on text or shapes that only one benchmark produces.

## Part 1. What the benchmarks do not cover

### Where we stand

Truth files exist for Juice Shop, DVWA, WebGoat, VAmPI and the OWASP Benchmark. Between them they label nine classes:
sqli, xss, cmdi, pathtraver, redirect, xxe, deserial, ldapi, xpathi. Bosun has about 40 checks, so about 30 have no
truth anywhere and can regress without any number moving.

| Gap | Why it exists | Fix |
|---|---|---|
| Classes with no truth: SSRF/OAST, JWT, OAuth/OIDC, GraphQL, CORS, host header, smuggling, upload, prototype pollution, SSTI, CRLF, race, cache poisoning/deception, TLS | no target in the set carries them | add targets below |
| Juice Shop 0/4, WebGoat 0/8 | `scan` has no browser step; both are single-page or session-bound apps | browser-assisted scan (separate work, not a target) |
| False positives measured on one target | `safe` entries exist only for the Benchmark | DVWA "impossible" level, WAVSEP false-positive cases, a clean-app corpus |
| API coverage | VAmPI is small; crAPI is not wired in | crAPI |
| About 560 Benchmark cases (crypto, hash, weak random, trust boundary, most secure-cookie) | not observable over HTTP | accept; exclude from the denominator in a "reachable" score so the headline stops penalising us for them |

### Proposed targets, in order

Image names and licences are unverified; each gets checked before it is added.

1. **DVWA at medium, high and impossible.** Cheapest step: the target is already wired. Medium and high show whether
   checks survive weak filters; impossible gives true safe twins for every class. Needs truth entries per level.
2. **crAPI.** Already on the WP-72 list. Gives JWT, BOLA, broken function-level authorisation, SSRF, mass assignment
   and an OpenAPI-style surface.
3. **DVGA (Damn Vulnerable GraphQL).** The only way to put a number on the GraphQL checks.
4. **WAVSEP.** Many small pages per class (LFI, RFI, redirect, XSS, SQLi) with explicit false-positive categories. It
   is the best match for our false-positive goal and for path traversal variants beyond the Benchmark's.
5. **A clean-app corpus** (for example Gitea, Grafana, WordPress, a static site). No truth file is needed: every
   finding is a false positive until a person says otherwise. This is the check on real-world noise.
6. **vulhub, selectively.** One container per CVE; pick the web-class ones (SSTI, deserialisation, SSRF, CRLF) to
   cover the remaining unlabelled classes.
7. **bWAPP or Mutillidae.** Breadth and cheap to run, lower priority because it overlaps DVWA.
8. **XBOW validation benchmarks**, if the licence allows. They are modern and end-to-end, but each needs its own flag
   check, so this is a harness change as much as a target.

### Harness work that goes with them

- A `reachable` flag in truth entries so unobservable cases leave the denominator.
- A per-class "no truth" report in `bench/run.py report`, so a check with no coverage is visible as such.
- Safe twins recorded in the truth files (`safe` entries) for every new target.
- Each target gets its own compose profile on the `bosun-bench` network. Nothing public is scanned.

### Order of work

DVWA levels, then crAPI, then the clean-app corpus. Those three raise the false-positive evidence and add the API
classes without new harness features. DVGA and WAVSEP follow.

## Part 2. A response-timing hint

### What exists

`timed()` and `is_quick()` (`crates/bosun-active/src/checks.rs`, `fingerprint.rs`) prove a planted sleep. They have no
baseline, no noise estimate and no outlier logic. `Answer.elapsed` is recorded for every probe, so the data is already
there.

### What the hint is

A low-confidence signal that a point is worth more scrutiny. It is never a finding and never changes a severity.
Examples of what it would notice: a probe that is consistently slower than the baseline (a query ran, a file was
read, an upstream call was made); a rejected input that returns much faster than accepted input (early validation
versus real processing).

### Design

1. **Samples, not extra requests.** A scan already sends the baseline and many probes per point. Record
   `(point, payload class, elapsed)` from those exchanges. No new traffic for the base case.
2. **Baseline per point.** Keep the baseline's samples (the original value, repeated: two more sends when a point is
   first measured; the cost is two requests per point). Estimate the centre as the median and the spread as the
   median absolute deviation, with a floor of 20 ms so a very quiet server does not make jitter look large.
3. **Compare by payload class.** Group probes by the check family that sent them (quote/syntax, traversal, command,
   template, and so on) and take each group's median. A group is flagged only when all hold:
   - at least 3 samples in the group;
   - the median differs from the baseline by more than 5 spreads and by at least 50 ms;
   - the difference has the same sign in more than 80% of the samples;
   - the baseline itself is not slow (the same guard `is_quick` gives now).
4. **Confirm before recording.** A flagged group is re-measured once, interleaved with baseline sends, to rule out
   drift. If it fails, drop it.
5. **Output.** A `hints` list on the scan result: point, class, baseline median, group median, sample count. The UI
   and SARIF show it as an informational note ("slower than baseline for quote probes, +180 ms, n=6"). SARIF level is
   `note`, not a result that counts toward findings.
6. **Use.** At Medium and High strength, a hinted point is retried with the heavier checks that normally run only on
   a hit (more payload variants, time-based sink checks). That is how "worth poking at" turns into action, and it
   keeps the extra cost to the points that earned it. The owner has decided that a hinted point does get these
   probes.
7. **Noise.** Timing is affected by load, caches and rate limits. The scan's own concurrency is a source of noise, so
   samples taken while the scan is rate-limited or backing off (`RATE_WAIT`) are discarded.

### What it must not do

- Raise a finding or change the confidence of one.
- Be tuned on the Benchmark. The thresholds above come from reasoning about noise, and they are checked on all
  targets with the clean-app corpus as the guard: on a clean app the hint rate should be low, and a high rate is a bug.

### Tests

- Unit tests for the statistics: constant data gives no hint; a step of 5 spreads gives one; one outlier gives none;
  mixed-sign differences give none.
- A testbed route whose handler is slower for quote input and one that jitters randomly; the first is hinted and the
  second is not. The randomised route uses a fixed seed.
- A regression test that a hint never appears in the findings count or the SARIF results.

### Cost and measurement

Two extra baseline sends per point and one confirmation per flagged group. On the Benchmark (about 600,000
requests) that is on the order of 2% more traffic. We would measure it with the memory and time columns that the
harness already reports, and publish the hint count per target beside the findings.

### Decisions

- The hint is part of the normal scan, with no flag. It shows in the report as an informational note. The clean-app
  corpus is the guard on its rate.
- A hinted point gets more probes (item 6), because the goal is to find more. The extra probes stay bounded: a
  per-point request cap, and only for the check families whose probe class was flagged.
- Still open: whether two extra baseline sends per point are acceptable, or whether Low strength should use only
  existing exchanges.

## Status, 2026-12-15

Built, uncommitted:

- **Targets:** DVWA medium, high and impossible (truth read from the image's source), Gitea as the first clean
  application, a `reachable` flag in truth entries, `bench/run.py coverage`. crAPI, WordPress, DVGA and WAVSEP are
  not wired in. Grafana was tried and dropped: a JavaScript shell gives a request-only scan nothing to scan.
- **Timing hint:** `crates/bosun-active/src/timing.rs`. As designed, with one change: three unmodified requests per
  point (two before the checks, one after) instead of two, so the baseline reaches the three samples it needs. It is
  part of the normal scan, an `Info`/`Tentative` note, excluded from `--fail-on`. The extra probes are the checks
  that go with the flagged input, re-run at the strongest setting, at most 60 requests per point, skipped for a
  check that already reported at that point. The cost on the Benchmark has not been measured: no baseline run yet.
- **Not done:** timing samples for header and cookie points under heavy concurrency have only been tried on the
  testbed; the real-application noise level is the first thing to read from the next baseline run.
