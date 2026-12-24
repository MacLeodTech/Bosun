# Close the scanner's major gaps: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Bosun's scanner beat ZAP on Juice Shop, DVWA, WebGoat, VAmPI, the OWASP Benchmark and crAPI with fewer false positives, scan single-page apps, and cover every OWASP Top 10:2025 category it can see from outside.

**Architecture:** Research first, each step ending in a measured table in `docs/benchmarks.md`. Then build in the order the research justifies, every step behind `bench/run.py gate` (a lost finding fails) and reporting request count and false positives. Detail for build tasks is written after the research reports, because their order depends on it.

**Tech Stack:** Rust 2024 workspace (`bosun-active`, `bosun-scan`, `bosun-crawl`, `bosun-browser`, `bosun-checks`), Python bench harness in `bench/`, Docker targets from `bench/compose.yaml`.

**Spec:** `docs/superpowers/specs/2026-12-21-road-to-1.0-design.md`. Research: `docs/scanner-research.md`. Coverage map: `docs/owasp-top10.md`. Starting point: PR #125 (`wp-72-dvwa-gaps`) merged into `main`.

## Global Constraints

- Checks rest on real-app behaviour; no payload, path or threshold is added because a benchmark scores on it.
- Branch for work; commit only when asked; never push or open a PR until the owner confirms. The owner merges.
- Ask before adding a dependency. No `unsafe`. Every outbound request goes through `bosun_scope::Gate::check`.
- Every bug fix gets a regression test that fails without the fix. Keep `docs/threat-model.md` in step.
- Before a push: `CARGO_BUILD_JOBS=4 scripts/preflight.sh --full`. Never `--workspace` locally.
- Published numbers come from `bench/results/results.json`, never typed by hand.
- A new check must not raise false positives on the clean apps (Gitea and the second clean app from R5).
- Stop only programs this session started. No `docker system prune`.

## Review Focus

1. A probe that changes server state (a prototype pollution or malformed-input probe) must revert or be idempotent, and must never take a target down.
2. A gain in found cases bought with a large rise in requests or false positives must show in the same report.
3. A randomized crawl must be seeded and repeatable: the same seed gives the same visit order.
4. A finding reported as "proven" must come from a deterministic check; a model's guess or a heuristic must be "suspected".
5. "Cannot see" categories (A09, parts of A03 and A06) must produce a stated limit in reports, never a clean pass.

---

## Phase 0: Land the groundwork

### Task 0: Merge PR #125 and move the research branch onto `main`

**Files:** none new.

- [ ] **Step 1:** Wait for the owner to merge PR #125 (the Trivy fix `14812da` is on it). Check `gh pr checks 125` is green first.
- [ ] **Step 2:** Rebase `scanner-research-plan` onto `main`; confirm `roadmap.md` now holds WP-91 to WP-110.
  Expected: `grep -c "WP-110" roadmap.md` prints at least 1.
- [ ] **Step 3:** Add the roadmap changes in Task 6 only after this step.

## Phase 1: Research (before any scanner change)

Each research task ends with a section in `docs/benchmarks.md` and a one-paragraph ruling on what it changes in Phase 2.

### Task 1 (R1): Reach trace on WebGoat, Juice Shop and crAPI

**Files:** Modify `bench/run.py` (a `trace` report from the existing `coverage` data), `docs/benchmarks.md`. Test: `bench/test_bench.py`.

**Interfaces:**
- Consumes: `results.json` reach fields (`tested`, `reached`, `called`, `missed`) from `bench/run.py coverage`.
- Produces: per truth case one of `not-reached`, `reached-not-called`, `called-not-tested`, `tested-not-found`, `found`.

- [ ] **Step 1:** Add `test_trace_classifies_each_truth_case` in `bench/test_bench.py` with one fixture per outcome. Run it; expected: FAIL (`trace` undefined).
- [ ] **Step 2:** Implement `trace(results, target) -> list[(class, path, stage)]` in `bench/run.py` and a `trace` command. Run the test; expected: PASS.
- [ ] **Step 3:** Run `bench/run.py run --targets webgoat-browser,juice-shop-browser` and `trace` on both; commit the table to `docs/benchmarks.md`.
- [ ] **Step 4:** Run ZAP with its Client Spider (the AJAX Spider is retired) on the same two targets with the same budget. Record found, requests and time next to Bosun's.

### Task 2 (R2): Why the three WebGoat SQL cases flap

**Files:** `docs/benchmarks.md`; any logging added stays behind the existing debug flag.

- [ ] **Step 1:** Run `attack8` alone ten times through a scan limited to that endpoint. Record found per run.
- [ ] **Step 2:** Run it ten times inside a full scan. Log pacing, back-off and the response state around each request to that endpoint.
- [ ] **Step 3:** Rule one of: state (the lesson must be reset), pacing, order, or detector sensitivity. Expected: one cause named with the evidence.
- [ ] **Step 4:** If the cause is a Bosun bug, write the failing regression test first (Phase 2 Task 7); otherwise record the fix as a bench change.

### Task 3 (R3): crAPI and the OWASP Benchmark with ZAP

**Files:** `bench/compose.yaml`, `bench/targets.json`, `bench/truth/crapi.json`, `bench/truth/expected/crapi.json`, `docs/benchmarks.md`.

- [ ] **Step 1:** Add crAPI to the compose file with a pinned image digest, its own sign-in in `targets.json`, and truth cases from its published challenge list, each probed live for existence.
- [ ] **Step 2:** Run Bosun on crAPI; seed `expected/crapi.json` with `bench/run.py baseline` from three runs and mark unstable cases `flaky`.
- [ ] **Step 3:** Run ZAP on the OWASP Benchmark in the background (hours). Record true positives, false positives and requests.
- [ ] **Step 4:** Pin the other target images by digest in `bench/compose.yaml` (owner's decision).

### Task 4 (R4): Read the techniques and the unmeasured checks

**Files:** `docs/scanner-research.md`, `bench/truth/*.json`.

- [ ] **Step 1:** Fetch and read "Successful Errors" in full; write probe strings and confirm signals into the research notes with the source.
- [ ] **Step 2:** Compare `active-prototype-pollution` with the safe probe list in the notes. Record which probes exist and which do not.
- [ ] **Step 3:** Read ZAP's active rule list and Burp's scan check list against our 24 checks with no truth. Write one truth case per check that can be measured; record the rest as "cannot measure here" with the reason.
- [ ] **Step 4:** Read the SoK's per-tool crawler results for ZAP, Arachni and Wapiti and add the numbers to the notes.

### Task 5 (R5/R6): Clean-app false positives and the OWASP coverage page

**Files:** `docs/owasp-top10.md`, `bench/targets.json`, `docs/benchmarks.md`.

- [ ] **Step 1:** Scan Gitea and one more clean app; read every finding by hand and record each as true or false with the reason.
- [ ] **Step 2:** For every "have" line in `docs/owasp-top10.md`, open the check and confirm it exists and what it matches. Fix any line that is wrong.
- [ ] **Step 3:** For each category pick one measured case on an existing target and add it to `bench/truth/`. Mark categories with none as open.
- [ ] **Step 4:** Remove "working draft" from the page only when every line is checked.

### Task 6: Roadmap and index

**Files:** `roadmap.md`.

- [ ] **Step 1:** Add WP-111 (A10: malformed-input pass), WP-112 (OWASP Top 10:2025 coverage page and measured cases). Numbers are provisional until this step.
- [ ] **Step 2:** Amend WP-107 (replayable paths, seeded random frontier, name-based page similarity, re-crawl), WP-109 (browser confirmation call and stored-XSS source and sink tokens), WP-92 (proven and suspected tiers), WP-94 (safe probe pack) with the research findings.
- [ ] **Step 3:** Fold in the earlier roadmap items: the three tracks, "Not for 1.0" (WP-30, WP-64 to WP-67), the WP-74 edit, the Trivy deadline 2026-12-30.

## Phase 2: Build (detail written when Phase 1 reports)

Order, each step behind the gate, reporting found, missed, new, request count and false positives:

1. **WP-107, then WP-108.** Interaction crawl with replayable paths, then API calls as targets with full bodies. A/B the crawl choices from the SoK on the reach measure.
2. **Task 7: stability fix** from R2, before cost work so recall can be read.
3. **WP-100, WP-95, WP-98.** Request cost: budgets and ordering, stack-driven payloads, soft-404.
4. **WP-92** (proven and suspected tiers), **WP-109** (DOM XSS taint, browser confirmation), then **WP-93** (host-level), **WP-96** (CSRF, session fixation).
5. **WP-94, WP-97, WP-111:** injection classes, IDOR and mass assignment, malformed-input pass.
6. **WP-110 last:** authenticated single-page apps; needs the real browser login (WP-56).
7. **Optional, decided after R1:** a model-guided crawl step, local and gated, crawl only.

## Checkpoints

- **CP1:** WebGoat stably finds 4 of 4 SQL cases over five runs, Juice Shop at least 2 of 4, VAmPI and DVWA unchanged, request count per run recorded.
- **CP2:** equal to or better than ZAP on all four targets, the Benchmark and crAPI, with a lower false-positive rate; every OWASP category has a measured case or a stated limit.
- Each step: `bench/run.py gate` exits 0.

## Open decisions for the owner

- Pin target images by digest now (proposed: yes, Task 3 Step 4).
- Run ZAP on the OWASP Benchmark first, in the background (proposed: yes).
- Whether a model-guided crawl step is wanted at all, and if so local only.
