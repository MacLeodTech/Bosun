# Browser Reach and Data Tracing Implementation Plan

> **For agentic workers:** execute with superpowers:executing-plans. Steps use checkboxes.

**Goal:** Test the requests button clicks send, trace `postMessage` and referrer data into script sinks, and report
script-built links that hand a new tab control.

**Spec:** `docs/superpowers/specs/2026-12-26-browser-reach-and-tracing-design.md`

## Global Constraints
- Every browser request passes the scope gate (`RequestPolicy`), as now.
- Clicks only where `submit_forms` is set; at most 10 a page, each on a fresh load.
- Tracing and links run only with `active-dom-xss`, which runs only when named.
- No new dependency. Testbed case and safe twin for each part, with a real-browser test.

## Review Focus
- A button labelled "Delete account" or "Log out": not clicked.
- A `postMessage` handler that checks `event.origin`: no finding.
- A page that prints the referrer without decoding it: no proven finding.
- A click that leaves for a site outside the scope: blocked by the gate.
- A page with no buttons: no extra loads beyond one.

### Task 1: Clicks in the browser crawl

**Files:** `crates/bosun-browser/src/{login.rs,driver.rs,engine.rs}`, `crates/bosun-browser/tests/real_browser.rs`,
`crates/bosun-testbed/src/` (a `/clicks` page).

**Interfaces:** `pub const MAX_CLICKS: usize = 10; pub const CLICKED: &str; pub const NO_BUTTON: &str;`
`pub fn click_script(index: usize) -> String` in `login.rs`. `BrowserPage::submit_forms` keeps its signature and,
after the forms, clicks; its doc says so.

The case it must cover (OWASP Benchmark): an `input[type=button]` inside a `<form action method=POST>`, bound by a
script, which sends `XMLHttpRequest` with a parameter named after a field's value. So: candidates are
`button:not([type=submit]):not([type=reset])`, `input[type=button]`, `[onclick]:not(a)`; a `button` with no type
counts only outside a form. Fill only **empty** fields of the button's form (same made-up values as `submit_script`,
whose value rules are shared, not copied). Skip when the text, `value`, `name`, `id` or `aria-label` matches
`delete|remove|destroy|clear|reset|logout|log ?out|sign ?out|pay|buy|order|send` (whole words).

- [ ] Real-browser test `buttons_are_clicked_only_when_asked_and_their_requests_are_reported`: with `submit_forms`
  the calls include `/clicks/save?` from the testbed page and not the `/clicks/delete` one; without it, neither.
- [ ] See it fail (no call to `/clicks/save`).
- [ ] Implement, run, commit.

### Task 2: `postMessage` and referrer sources

**Files:** `crates/bosun-browser/src/{domxss.rs,engine.rs,driver.rs,mock.rs}`, `crates/bosun-browser/tests/`,
`crates/bosun-testbed/src/`.

**Interfaces:** `Source::Message`, `Source::Referrer`. `Probe { url, window_name, message: Option<String>,
referrer: Option<String> }`; `BrowserPage::trace(&mut self, probe: &Probe, canary: &str)`;
`instrument_script(probe: &Probe, canary: &str)`.

The injected script does both, so the driver gains no new step:
- message: after `load`, dispatch `MessageEvent('message', {origin: 'https://bosun.invalid', data})` three times:
  the value; its JSON text `{"data","message","msg","html","url","text","content","value","type"}`; and a proxy that
  answers the value for any string property and for `toString`. One load covers all shapes.
- referrer: override `document.referrer` with `new URL('https://bosun.invalid/?' + value).href`, so it is encoded
  as a browser would encode it (a page that does not decode it cannot be proven).

Both only where the whole URL is probed (not `routes_only`), so two more loads a URL.

- [ ] Mock test: a tracer that sinks the message yields one finding with `Source::Message`; see it fail.
- [ ] Real-browser cases: `/dom/message` (to `innerHTML`, proven), `/dom/message-safe` (checks `origin`, silent),
  `/dom/referrer` (decodes it, proven), `/dom/referrer-safe` (does not, not proven). See them fail.
- [ ] Implement, run, commit.

### Task 3: Script-built links

**Files:** as task 2, and `crates/bosun-api/src/browsercrawl.rs`.

**Interfaces:** `Trace.openers: Vec<String>` (capped like hits); `scan_url` returns
`Scanned { xss: Vec<DomXss>, openers: Vec<String> }`, openers from the first load, once each. `READ_JS` lists
`a[target=_blank][rel~=opener]` whose origin differs from the page's. `browsercrawl` reports each as check
`reverse-tabnabbing` (Low, Firm, CWE 1022).

- [ ] Parse test (page-written list is capped, non-strings dropped) and real-browser case `/dom/links` (script adds
  one such link and one `noopener` one; exactly one reported). See them fail.
- [ ] Implement, run, commit.

A link that is also in the served HTML may be reported by the passive rule too; accepted.

### Finish
- [ ] Docs: `docs/wstg-coverage.md` (CLNT rows), `docs/threat-model.md` (clicks), coverage note.
- [ ] `cargo test`, clippy, `scripts/preflight.sh --full`.
- [ ] Measure: a subset of the click-driven Benchmark cases with `--browser --test-system`; DVWA and Juice Shop in
  browser mode; record detection, false positives and requests in `docs/benchmarks.md`.
