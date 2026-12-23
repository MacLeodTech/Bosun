# Phase 5: APIs and Single-Page Apps, Outline

**Not ready to build.** Items 9 and 10 of `docs/scanner-improvements.md` each need their own design first.

## 5a: APIs (WP-108)
Scope: every method and body kept from crawled calls, the page's token carried, full OpenAPI and GraphQL schema
import, WebSocket messages as targets.
Questions for its design: which of these is missing today (start by reading `import`, `targets.rs` and
`browsercrawl.rs`); how non-safe methods are gated; how a WebSocket point is expressed in `points.rs`.
Measure with VAmPI, Juice Shop's REST API, and crAPI (not wired into the bench; wiring it is its first task).

## 5b: DOM issues and signed-in single-page apps (WP-109, WP-110)
Scope: taint from sources to sinks, client prototype pollution, `postMessage`; sessions held in `localStorage`,
recorded login re-run, the path restored in a real browser. Also the 97 Benchmark cases that need a button clicked
(WP-107).
Questions: instrumentation or protocol-level taint; where the browser session lives between crawl and scan.
Measure with Juice Shop (signed in), WebGoat.

**Order:** 5a before 5b; 5b's login work also helps phase 2 on single-page apps, so if Juice Shop's access case
fails there for want of a `localStorage` session, pull that part forward.
