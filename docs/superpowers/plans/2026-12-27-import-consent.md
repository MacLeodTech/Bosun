# Consent for imported requests Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** `bosun scan --import` sends a write only when the user agreed to writes.

**Architecture:** The CLI filters the imported requests before they become scan targets. Targets given to the API by
hand are unchanged.

**Tech Stack:** Rust; no new dependency.

**Spec:** `docs/superpowers/specs/2026-12-27-api-endpoint-list-design.md`, rule 1.

## Global Constraints
- `GET`, `HEAD`, `OPTIONS` and a GraphQL `query`: always.
- `POST`, `PUT`, `PATCH` and a GraphQL `mutation`: `--post-forms` or `--test-system`.
- `DELETE` and any other method: `--test-system` only.
- The scan lists what it held back.

## Review Focus
- A file holding only writes: the scan stops and names the flag, and does not scan nothing successfully.
- A GraphQL mutation must not pass as a query (leading space, comment or anonymous form: held back).
- A lower-case method in a recording is judged the same as upper-case.
- A long list of held requests is cut, with the count of the rest.
- A recording (HAR, Burp) follows the same rule as a definition.

### Task 1: Filter imported requests

**Files:** Modify `crates/bosun/src/scan_cmd.rs` (tests in its `import_tests`), `docs/threat-model.md`, `docs/ci.md`,
`docs/migration.md`.

**Interfaces:** Produces `fn needs_flag(format: Format, method: &str, body: &[u8], a: &ScanArgs) -> Option<&'static str>`;
`import_targets` returns `(targets, notes, held)`.

- [ ] Write the failing tests: one per constraint line and per Review Focus line.
- [ ] `cargo test -p bosun import_tests`: the new tests fail.
- [ ] Implement.
- [ ] `cargo test -p bosun`, clippy and `scripts/preflight.sh` pass.
- [ ] Repeat the local-server probe: no `DELETE` or `POST` without a flag.
