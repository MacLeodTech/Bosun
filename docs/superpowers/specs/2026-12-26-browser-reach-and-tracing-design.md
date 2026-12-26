# Browser reach and data tracing: design

Status: **approach B chosen by the owner, 2026-12-26; this design awaits approval.**

## Intent
Find what only shows up once scripts run: requests sent by a button click, `postMessage` handlers that act for any
sender, script-built links that hand a new tab control, and attacker-controlled values that reach dangerous script
functions. It closes the two open items of phase 4 task 2 and the 97 Benchmark misses that need a click.

**Not goals:** full taint tracking; signed-in single-page apps whose session lives in `localStorage` (rest of phase
5b); API work (phase 5a).

## What exists
- The browser crawl loads pages, reads links and forms from the DOM, and with `submit_forms` (`--test-system` or
  `--post-forms`) fills and submits forms that scripts handle. It does not click other buttons.
- `active-dom-xss` (only when named) injects a script before the page's own that watches the dangerous functions,
  puts a marker in each query and hash parameter, the fragment and `window.name`, and proves a hit with a payload.

## Approaches
- **A. Clicks, `postMessage` handlers and links only.** Smallest; does not follow data.
- **B. A plus data tracing** (chosen). Extends the marker tracing that `active-dom-xss` already does to new sources.
  A value that the page re-encodes, splits or hashes loses the marker and is missed.
- **C. Real taint tracking** (rewriting the page's scripts, or a patched browser). Sees transformed values; far
  more code and a larger attack surface. Not proposed.
- **Order:** this was phase 5b, planned after 5a (APIs). It is pulled ahead of 5a.

## Parts

### 1. Clicks in the browser crawl
- Only where forms are already submitted (`submit_forms`).
- Elements: `button` and `input[type=button]` outside a submitted form, and `[onclick]` elements that are not links.
- At most 10 a page, each on a fresh load; the requests each click makes become scan targets, as form submissions do.
- Skipped by label, name or id: delete, remove, destroy, clear, reset, logout, sign out, pay, buy, order, send.
  A label list is not a guarantee, which is why clicking needs a test system or `--post-forms`.

### 2. New sources for tracing (`active-dom-xss`, unchanged opt-in)
- **`postMessage`:** after the load, a message event is dispatched with a foreign origin. Its data is the marker as
  text, as JSON text, and as an object that answers the marker for any property read. A handler that checks the
  origin ignores it; one that passes it to a watched function is reported, and proven with a payload as today.
- **Referrer:** the page is loaded with a referrer that carries the marker.
- Not cookies or storage: an attacker who can write them already needs another flaw.

### 3. Rendered links
After scripts run, links with `rel="opener"` and `target="_blank"` to another site are reported with the existing
`reverse-tabnabbing` id.

## Safety
Every request still passes the scope gate in the browser. Clicks can change data: see part 1. The dispatched
message stays inside the loaded page.

## Proof and measurement
A planted page and a safe twin in the testbed for each part, with a real-browser test. Then: the Benchmark's
click-driven cases (a subset), DVWA and Juice Shop with `--browser`, comparing detection, false positives and requests.

## Left to the builder
How an element is addressed between loads; the number of message shapes; timeouts.
