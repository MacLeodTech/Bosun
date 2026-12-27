# Headers set by page scripts: design

Status: approach approved by the owner (2026-12-27); this write-up awaits review.

## Intent
A script can put a value in a request header that no form or link shows. The browser crawl sees the request but keeps
only its method, address, content type and body, so the scan never sends that header and never tests it. Keep it, send
it, and test its value.

**Goals:** a header a page's script set is part of the scan target and an insertion point.
**Non-goals:** testing header *names*; sessions held in `localStorage` (phase 5b).
**Anti-goals:** altering a credential or an anti-forgery token; more requests spent on headers every browser sends.

## Expected gain
For applications that read their own headers. Little or none on the OWASP Benchmark: its header pages name the header
after a form field, and form fields are already tried as headers.

## Approaches
| | Trade-off |
|---|---|
| **A. Keep every header the browser does not add itself (chosen)** | Finds any name; needs a list of standard names |
| B. Keep only `X-` headers | Simpler, misses other custom names |
| C. Wrap `fetch` and `XMLHttpRequest` in the page | Exact, but more of our code runs inside the target's page |

## Design
Three kinds of request header, by name, ignoring case:

1. **Left out** (the browser's own, or set elsewhere already): `accept`, `accept-encoding`, `accept-language`,
   `cache-control`, `connection`, `content-length`, `content-type`, `cookie`, `dnt`, `host`, `if-modified-since`,
   `if-none-match`, `origin`, `pragma`, `priority`, `range`, `referer`, `upgrade-insecure-requests`, `user-agent`,
   and anything starting `sec-` or `proxy-`.
2. **Sent unchanged:** `authorization`, `x-requested-with`, request-tracing headers (`traceparent`, `tracestate`,
   `baggage`, `sentry-trace`, `x-request-id`), and any name containing `csrf`, `xsrf`, `token`, `auth`, `session`,
   `api-key` or `apikey`.
3. **Sent and tested:** everything else.

A header the scan was given (`-H`) is on every request the page makes. It is left as the scan gave it and never tested.

- At most 8 headers a call. Names and values are the page's, so both are length-capped and must be single lines.
- `Call` carries the headers; `ScanTarget` says which of them to test. Targets from imports and history are unchanged.
- The crawl treats two calls as different when their tested header names differ, and a button that reveals a new name
  counts as having sent something new.

## Constraints
- Every request still passes the scope gate; a header is sent only with the request it was seen on.
- No new dependency. `docs/threat-model.md` gains a line: header values the page set are stored with the target, as
  bodies are.
- `ScanTarget` is part of the API, so the OpenAPI description and `web/src/lib/api-types.ts` are regenerated.

## Proof
- Unit tests for the three kinds, the cap and a given header.
- A testbed page whose script sends a header the server reflects unsafely, and a safe twin, found and not found by a
  real-browser scan.
- The click-driven Benchmark subset before and after: nothing lost.

## Left to the builder
Field names, and where the lists live.
