# Land the scanner branch and gate on recall: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Get the 21 scanner commits of `wp-72-dvwa-gaps` onto `main` safely, make a lost finding fail a check instead of passing unseen, and re-measure WebGoat honestly. Then outline what follows (modern apps, usability).

**Architecture:** Track 1 step 1 of the road-to-1.0 design. No scanner behaviour changes here; the work is verification, one new bench command (`gate`), measurement and docs. Scanner and usability tracks later run in parallel on separate worktrees.

**Tech Stack:** Rust 2024 workspace (`bosun-active`, `bosun-scan`, `bosun-crawl`), Python harness in `bench/` (`run.py`, `test_bench.py`, unittest), Docker for targets.

**Spec:** `docs/superpowers/specs/2026-12-21-road-to-1.0-design.md`

## Global Constraints

- Branch and commit only on a branch; commit only what a task says. **Never push or open a PR until the owner confirms.**
- Checks rest on real-app behaviour; no payload, path or threshold added because a benchmark scores on it (owner's standing rule).
- Ask before adding a dependency. No `unsafe`. Existing migrations never edited. Every bug fix gets a regression test that fails without it.
- Before a push: `scripts/preflight.sh --full` (with `CARGO_BUILD_JOBS=4`).
- Backups of branches or files: the `wp-72-dvwa-gaps-backup` ref already exists; file backups go in `~/docker/storage/backups/bosun/`.
- Published numbers come from `bench/results/results.json`, never typed by hand.

## Review Focus

1. A target that failed to start or sign in (its entry holds `error`, no `tools`) must make the gate fail, not pass as "0 missed".
2. A target with no expected file must not fail the gate; it prints "no baseline" for that target.
3. A `flaky` expected case that is not found is `unstable` and must not fail the gate; a non-flaky one that is not found must.
4. The merged `roadmap.md` can hold stale index rows from either side (WP-74 shown open, WP-91 to WP-110 missing).
5. Docs and roadmap numbers that disagree with `results.json` (the DVWA 3/8 figure from `main` survives somewhere).

---

### Task 1: Prove the merged branch and prepare the PR text

The merge of `main` into `wp-72-dvwa-gaps` is committed in the worktree `/home/plex/projects/bosun-wp72`; its only conflict (`crates/bosun-active/src/lib.rs`, `send_core` takes `signed: bool, reuse: bool`) is resolved.

**Files:**
- Modify: `roadmap.md` (worktree), only where the merge left a stale row (Review Focus 4 and 5)
- Create: `docs/superpowers/plans/` is not touched; PR text goes in `/tmp/claude-1000/s/062314662227/scratchpad/pr-body.md`

**Interfaces:**
- Produces: a green branch `wp-72-dvwa-gaps` and a PR body, both for Task 4 and the owner.

- [ ] **Step 1: Read the preflight result.** Run: `tail -40 /tmp/claude-1000/s/062314662227/scratchpad/preflight.log`. Expected: ends with `EXIT 0`. If it holds `FAILED:` lines, fix each in the worktree with a commit per fix (a regression test first) and rerun `CARGO_BUILD_JOBS=4 scripts/preflight.sh --full`.
- [ ] **Step 2: Add a regression test for the merge point.** In `crates/bosun-active/tests/` (the file the smuggling check tests live in) add `a_signed_in_scan_still_chains_the_smuggling_confirmation`: a scan with a login and the smuggling check on a testbed target, asserting the confirming request goes over the kept connection (`reuse`) and a lost session is still marked. Run it with `cargo test -p bosun-active a_signed_in_scan_still_chains`; expected PASS. If it fails, the conflict resolution lost one side's behaviour: fix `send_core` callers.
- [ ] **Step 3: Remove stale roadmap rows.** In the worktree's `roadmap.md`, confirm: the index row for WP-74 reads `[~]` with "All four slices merged (#115)"; the intro says "WP-01 to WP-100" or later consistently; the "Where we are" "Next" bullet matches `main`'s. Fix by hand; keep the newer state of each row.
- [ ] **Step 4: Check the numbers.** Run: `grep -rn "3/8\|37.5" docs/benchmarks.md roadmap.md`. Expected: only in text that says what the figure was before. Fix any current claim to match `docs/benchmarks.md` (DVWA 7/8; OWASP Benchmark 561/1415, false positives 0/1325).
- [ ] **Step 5: Write the PR body** to the scratchpad path: what the 21 commits do (group by WP-72, WP-91, WP-92, WP-99, WP-101, WP-102), the measured table from `docs/benchmarks.md`, the merge note about `signed` and `reuse`, and what is left (ZAP not yet run on the OWASP Benchmark, Juice Shop 0/4, WebGoat).
- [ ] **Step 6: Commit** `git -C /home/plex/projects/bosun-wp72 add roadmap.md crates && git -C /home/plex/projects/bosun-wp72 commit -m "Merge follow-up: stale roadmap rows, regression test for signed and chained sends"`. **Stop and show the owner the PR body; do not push.**

---

### Task 2: A recall gate in the bench harness

**Files:**
- Modify: `bench/run.py` (new `gate` and `cmd_gate`, one entry in `main()`'s command list)
- Test: `bench/test_bench.py` (class `Scoring`)
- Modify: `docs/benchmarks.md` ("Running it" block: one line for `gate`), `scripts/preflight.sh` is **not** changed (a gate needs Docker and hours; it runs on demand and in the manual `bench` workflow)

**Interfaces:**
- Consumes: `results.json` as written by `write_results`: `results["targets"][name]` is either `{"error": str}` or `{"tools": {"bosun": {..., "recall": {"expected": int, "found": int, "missed": [[class, path]], "unstable": [...], "new": [...], "unlisted": int}}}}`. `recall` is absent when the target has no expected file.
- Produces: `gate(results: dict) -> tuple[list[str], list[str]]` returning `(problems, notes)`; `cmd_gate(a) -> None` printing both and calling `sys.exit(1)` when `problems` is not empty. CLI: `python3 bench/run.py gate [--out DIR]`.

- [ ] **Step 1: Write the failing tests** in `Scoring`:
  - `test_gate_fails_on_a_missed_expected_case`: results with `recall.missed == [["sqli", "/a"]]` give one problem naming the target, class and path.
  - `test_gate_ignores_unstable_cases`: `missed == []`, `unstable == [["sqli", "/a"]]` give no problem.
  - `test_gate_fails_on_a_target_that_did_not_run`: `{"webgoat": {"error": "no sign-in"}}` gives a problem containing `"webgoat"` and `"did not run"`.
  - `test_gate_notes_a_target_without_a_baseline`: a target whose bosun entry has no `recall` gives no problem and one note containing `"no baseline"`.
- [ ] **Step 2: Run to verify they fail.** Run: `python3 -m unittest bench/test_bench.py -k gate -v` from the repo root. Expected: FAIL, `module 'run' has no attribute 'gate'`.
- [ ] **Step 3: Implement** `gate` and `cmd_gate` in `bench/run.py` next to `cmd_baseline`; register `("gate", cmd_gate)` in `main()` (it takes `--out` like `score`). Only the `bosun` tool is judged.
- [ ] **Step 4: Run to verify they pass.** Run: `python3 -m unittest bench/test_bench.py -v`. Expected: all pass, including the existing tests.
- [ ] **Step 5: Try it on real output.** Run: `python3 bench/run.py gate --out bench/results` after a `run --targets vampi`. Expected: exit 0 and `vampi: 1 of 1 expected cases found`. Then temporarily rename a path in `bench/truth/expected/vampi.json` and expect exit 1; restore the file.
- [ ] **Step 6: Commit** `git add bench/run.py bench/test_bench.py docs/benchmarks.md && git commit -m "Bench: gate on lost recall (WP-99)"`.

---

### Task 3: Re-measure WebGoat, five runs

Settles the "not settled" line of WP-102 and the flaky-case note of WP-99/101 with data, not one run.

**Files:**
- Modify: `docs/benchmarks.md` (a short "WebGoat, five runs" table), `roadmap.md` (WP-99, WP-101, WP-102 "Left" lines)
- Possibly modify: `bench/truth/expected/webgoat.json` (only to add or remove `flaky: true` on cases the five runs justify)

**Interfaces:**
- Consumes: `bench/run.py run --targets webgoat --tools bosun --out DIR` (Task 2's `gate` is used on each output).
- Produces: per run: findings found of the expected cases, requests, boolean SQL injection requests, tentative SQL injection findings. These feed the later modern-apps plan (WP-106 to WP-108).

- [ ] **Step 1: Run five scans** into five directories: `for i in 1 2 3 4 5; do python3 bench/run.py run --targets webgoat --tools bosun --out /tmp/claude-1000/s/062314662227/scratchpad/webgoat-$i; done`. Expected: five `results.json` files, none with `error`. (Each run builds and starts the container; allow time.)
- [ ] **Step 2: Tabulate** from the five `results.json` (`recall.found`, `recall.missed`, `recall.unstable`, `requests`, tentative SQL injection count from `bosun.json`). Put the table in `docs/benchmarks.md` under "Results" with the date and the Bosun commit.
- [ ] **Step 3: Decide the flaky marks from the table.** A case found in all five runs: not flaky. A case found in some and not others: `flaky: true`. A case found in none: stays out of the expected file, listed in `docs/benchmarks.md` as a miss that WP-107 or WP-108 must fix. Edit `bench/truth/expected/webgoat.json` accordingly.
- [ ] **Step 4: Run the gate** on one of the runs: `python3 bench/run.py gate --out <dir>`. Expected: exit 0 with the edited file.
- [ ] **Step 5: Update the three roadmap entries** with the measured figures (what changed, what is still not settled), and strike "Measure the savings" lines that are now done.
- [ ] **Step 6: Commit** `git add docs/benchmarks.md roadmap.md bench/truth && git commit -m "WebGoat: five measured runs, flaky cases settled (WP-99, WP-101, WP-102)"`.

---

### Task 4: Bring the work to `main` (owner decides the push)

**Files:**
- Modify (on a new branch `roadmap-1.0` from `main`, after the PR merges): `roadmap.md`, plus `docs/superpowers/specs/2026-12-21-road-to-1.0-design.md` and this plan

**Interfaces:**
- Consumes: the owner's yes to push (a hard stop), a merged `wp-72-dvwa-gaps`.

- [ ] **Step 1: Ask the owner** to confirm pushing `wp-72-dvwa-gaps` and opening the PR with the body from Task 1. Do nothing until they say yes.
- [ ] **Step 2: On yes:** `git -C /home/plex/projects/bosun-wp72 push -u origin wp-72-dvwa-gaps`, then `gh pr create --base main --title "Scanner: DVWA parity, sessions, confidence, recall baseline (WP-72, WP-91, WP-92, WP-99, WP-101, WP-102)" --body-file <pr-body.md>` with the attribution line from the session.
- [ ] **Step 3: Watch CI** (`gh pr checks --watch`). Fix failures by commits on the branch; do not merge: the owner merges.
- [ ] **Step 4: After the merge,** delete the branch (local, remote, worktree `bosun-wp72`, and `wp-72-dvwa-gaps-backup`) the same day, per the roadmap's housekeeping rule.
- [ ] **Step 5: Roadmap and design onto `main`** on `roadmap-1.0`: in `roadmap.md` replace "Where we are" "Next" with the three tracks and checkpoints of the design; move WP-30, WP-64, WP-65, WP-66, WP-67 to a "Not for 1.0" list; carry over the uncommitted WP-74 edit that `main`'s working tree holds; add the Trivy deadline 2026-12-30 to the side list. Commit with the design doc and this plan, one commit. Ask before pushing.

---

## What follows (outline only; each gets its own plan)

**Track 1, next plan: modern apps (WP-106, WP-107, WP-108).** Start with WP-106: trace what the browser crawl reaches, only sees as a call, or misses on WebGoat, Juice Shop and crAPI (wire crAPI into `bench/compose.yaml` and `targets.json` with its own sign-in), and run ZAP with its AJAX spider for a fair comparison. Its table in `docs/benchmarks.md` decides the split of WP-107 and WP-108 into pull requests.

**Track 2, usability (parallel, files: `web/`, `docs/site/`, `e2e/`). First four tasks of its plan:**
- **U1 UI review.** Run `BOSUN_E2E_SHOTS=1 npm test` in `e2e/` for screenshots, then use `/frontend-design` on the rail, History, Intercept, Repeater, Target and Settings. Output `docs/ui-review-2026-12.md`: findings ordered by what a first-time user meets first. Scans and Findings pages wait for track 1.
- **U2 First-run path.** A Playwright test `e2e/tests/00-first-run.spec.ts` that takes a fresh engine through: open the UI, install the CA, capture one request, start a scan on the testbed, open the report. Each step that needs reading docs becomes a fix.
- **U3 Docs on a clean install.** Follow every page of `docs/site/` in a fresh container; log each command that fails or each sentence that is wrong; fix. Includes running the Caddy and nginx snippets in `reverse-proxy.md` (the open WP-70 item).
- **U4 Fixes from U1.** The top items of the UI review, one pull request each, keeping the CSP rules.

**Track 3: evidence bundle.** A short brainstorm before its plan, after track 1 is under way.
