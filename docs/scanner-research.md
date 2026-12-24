# Scanner research notes

What published research and the other scanners teach us, and what Bosun takes from it. Written 2026-12-21
for the scanner-gap plan (`docs/superpowers/plans/2026-12-21-scanner-gaps-research-and-build.md`).

How to read this page:

- **Read in full** means the paper's text was extracted and read. **Skimmed** means search results or a vendor page only.
- Numbers are the authors' own, from their own test sets. They show direction, not what Bosun will get.
- "Adopt" is a proposal for a work package, not a promise. Each one is measured against `bench/` before it counts.
- Standing rule: every check rests on real-app behaviour, never on a benchmark's text.

## 1. Crawling and reach

### Black Widow (IEEE S&P 2021): read in full

Source: [Black Widow: Blackbox Data-driven Web Scanning](https://www.cse.chalmers.se/~andrei/bw21.pdf).

- **Navigation model.** A directed graph. A node is a page plus client-side state. An edge is an action: a GET, a form
  submission, an iframe or a JavaScript event. Every edge remembers the edge before it, so a path can be replayed.
- **Replaying a path.** To follow an edge that is not a plain GET, walk back to the nearest GET edge and replay forward.
  It re-submits the real form instead of replaying a captured request, which survives CSRF nonces and one-time IDs.
  GET counts as safe by default (a setting can turn that off).
- **Traversal.** Breadth-first, with a bias towards forms. A form with a password field is treated as a chance to
  sign in again. Pages with the same URL apart from query and fragment count as "similar", with a hard cap on
  similar actions to stop endless crawls such as a calendar's "next week".
- **Inter-state dependencies (stored XSS).** Every input gets a unique token of eight lowercase letters. Every later
  page is searched for tokens. A hit links the input (source) to the page that shows it (sink), and that pair is
  attacked. This is what finds stored XSS across pages.
- **Confirmation.** Every page gets an injected `xss(ID)` function. Payloads call it with a random ID. A finding counts
  only when the browser really ran the call. The authors report no false positives in their tests.
- **Results.** 63% to 280% more code coverage than other crawlers, and 25 vulnerabilities across 10 apps (6 new).
- **Stated weakness.** In-browser instrumentation is fragile; a modified engine would be sturdier.

Adopt: replayable paths on every edge (WP-107); source-and-sink tokens for stored XSS and the browser confirmation
call as the proof tier (WP-109, WP-92).

### State of the Krawlers (USENIX Security 2024): read in full

Source: [SoK: State of the Krawlers](https://www.usenix.org/system/files/usenixsecurity24-stafeev.pdf). 102 crawler
configurations on 11 apps, measuring code, link and JavaScript coverage.

- **Randomized breadth-first beats the common choices:** +8.1% code, +12% links, +21% JavaScript over plain
  breadth-first. Its top configurations are all randomized. No single best configuration exists.
- **Page similarity matters.** Comparing URL path plus query-parameter names (not values) gave +13.6% links over exact
  URL equality. Perceptual hashing cut link coverage by about 60%. Two DOM-widget tree comparisons gave the best code
  coverage (+6.5%).
- **Depth.** Going from the first page to 10 pages roughly tripled link coverage (+254%). Depth of five or more helps
  most when time is short; under about 100 seconds the algorithm choice barely matters.
- **Re-crawling** raised coverage, more for randomized crawlers.
- **ZAP, Arachni, Wapiti and Skipfish** were run as crawlers too. The per-tool numbers were not extracted.

Adopt: a seeded random frontier, name-based page similarity and one re-crawl pass in WP-107, each A/B tested on our
reach measure (WP-106). Seed the randomness so a bench run can be repeated.

### YuraScanner (NDSS 2025): read in full

Source: [YuraScanner](https://www.ndss-symposium.org/wp-content/uploads/2025-388-paper.pdf), code at
`github.com/pixelindigo/yurascanner`.

- **Idea.** A language model picks the next action to finish a task such as "create a coupon". It sees a simplified page
  where each action has a number, and answers with a number. It never touches the page directly.
- **The attack stage is not an LLM.** It reuses Black Widow's XSS engine, so the comparison isolates the crawler.
- **Results (20 apps).** 12 new XSS against 3 for Black Widow. 55% more forms and 35% more URLs. The new surface was
  mostly different from what plain crawlers find and reached up to 15 steps deep; the shared surface sat within 3 steps.
- **Reliability.** 77% of generated tasks were valid; 61% of valid tasks ran correctly. A failed state-changing task
  breaks every task that depends on it. One run deleted the only user and locked itself out.
- **Cost.** Defaults to a hosted model (GPT-3.5). Call counts and cost were not reported in the parts we read.

Adopt (later, optional): a crawl-only task step behind the scope gate, decided after R1 shows where reach is lost.
It would need a local-model option and a rule against destructive tasks.

### Others, skimmed

- Enemy of the State (2012) infers a server-side state machine; it needs to reset the app, so it does not suit live targets.
- SSBW (2023) filters near-duplicate states to limit state explosion. Hoyen and CrawlMLLMs (2025) predict intent or use
  multimodal models for forms. SpiderSapien (2026) uses a model to fill forms. Not read.
- ZAP is retiring its AJAX Spider and DOM XSS add-on for a Client Spider (ZAP blog, 2026). A user report says its
  DOM XSS rule missed Juice Shop's search page.

## 2. Detection techniques

### Non-destructive probes: read in full (slides)

Source: Gareth Heyes, [Server side prototype pollution: black box detection without the DoS](https://portswigger.net/kb/papers/firuaml/server-side-prototype-pollution.pdf).

Probes that change behaviour a little and can be undone. Each is sent in a JSON body or a query and the response is
compared with one sent before:

- `json spaces` changes the padding of a JSON reply.
- `status` set to 510 changes the status code.
- `exposedHeaders` adds `Access-Control-Expose-Headers`.
- a `content-type` of charset `utf-7` changes how a JSON reply is encoded.
- `parameterLimit`, `ignoreQueryPrefix` and `allowDots` change how a query is parsed.
- a reflected `__proto__x` property, or a `__proto__` property that is dropped from the JSON reply.
- Generic test: setting `__proto__.__proto__` to an object throws an error; to null or a primitive, it does not.

Probes that **break the server** and are not to be used: `encoding`, `expect`, `constructor.keys`.

Out-of-band probe: a Node option such as `--inspect=host` set through the prototype. Obfuscate the callback host in the
payload (`id""` style quoting) so scrapers that fetch hosts from traffic do not cause false positives.

Adopt: a probe pack for WP-94 with the rule "compare, confirm, revert". The existing `active-prototype-pollution` check
needs comparing against this list first (R4).

### Proof and verification

- **XBOW** ([post](https://xbow.com/blog/we-ran-1060-autonomous-attacks)): discovery and validation are separate. "Creative
  AI discovers. Deterministic logic decides what's real." A safety checker vets every action. Its per-class validators
  are not published. Findings counts are self-reported; critics say it favours volume.
- **Invicti** proof-based scanning confirms with a safe read-only exploit; it claims 99.98% accuracy on confirmed
  findings (vendor figure, unverified). **Google's PageBreak** pairs deterministic validators with a looser tier, so
  unverified reports do not flood anyone.
- Adopt: WP-92 reports two tiers, **proven** (a deterministic check passed) and **suspected**, and never mixes them.

### PortSwigger Top 10 web hacking techniques of 2025: list read, articles not

Source: [Top 10 of 2025](https://portswigger.net/research/top-10-web-hacking-techniques-of-2025). Ranked list:
1 Successful Errors (error-based and polyglot detection of blind SSTI and code injection), 2 ORM leaks through search
and filter features, 3 blind SSRF made visible by redirect loops, 4 Unicode normalization, 5 SOAPwn (.NET WSDL),
6 ETag length leak, 7 Next.js cache poisoning, 8 redirect-leak by connection pool, 9 HTTP/2 CONNECT port scanning,
10 parser differentials (talk only).

- Not retrieved: the "Successful Errors" article itself. R4 finds it before WP-94 starts, so no probe strings are
  written from memory.
- Candidates for black-box automation, unverified: 1, 2, 3, 4. Items 6 and 8 are browser-side leaks; 5 and 9 need a
  specific stack.

### Burp and ZAP, skimmed

- Burp's JavaScript analysis parses scripts into a syntax tree and also runs the page in a headless browser, injecting
  markers at controllable DOM sources. DOM Invader traces markers to hooked sinks and also covers DOM clobbering,
  prototype pollution and request sinks.
- Burp crawls and audits in parallel and re-scores its audit queue whenever the crawl finds something new.
- ZAP's rules are packaged in add-ons by status (release, beta, alpha); a scan policy chooses which run and how hard.

## 3. APIs, GraphQL and tokens: skimmed

- RESTler infers producer and consumer links from an OpenAPI spec and chains requests; it mostly reports 5xx.
  Schemathesis is property-based. A 2026 paper (arXiv 2604.00702) finds most REST fuzzers cannot detect BOLA or BFLA,
  and that new oracles risk false positives. Adopt: a two-account differential with exact ownership evidence (WP-97).
- GraphQL: disabling introspection is not enough, suggestions should be off too (OWASP WSTG). Authorisation can be
  enforced per operation but skipped when operations are batched or aliased. Field-level authorisation is often missed.
- JWT: a modified token is not an exploit unless the server accepts it. Report only on acceptance.
- Nuclei's DAST mode fuzzes only URLs that already have query parameters; we should also cover headers, JSON bodies and
  path segments (we already do).

## 4. Benchmarks and comparisons

- ZAP's path traversal true-positive rate stayed near 15% on the OWASP Benchmark in versions 2.12.0 and 2.13.0
  (arXiv 2501.05907). Our run is at 101/133.
- A 2024 vendor benchmark dropped ZAP from its DVWA comparison for 88 false SQL injection findings. The vendor sells a
  competing scanner; treat it as a hint.
- No authoritative Burp-on-OWASP-Benchmark scorecard exists. We would run it ourselves.
- Other suites to consider: WAVSEP (old), the XBOW validation set (not checked).

## 5. LLM-assisted scanning: position

Published systems share one shape: a model **navigates and fills forms**, deterministic code **attacks and proves**.
Bosun keeps that shape if it ever adds a model. Anything it reports must pass a deterministic check, and a model's
guess alone is never a finding. Not for 1.0 unless R1 shows reach cannot be fixed otherwise.

## 6. Gaps in this research

- Not read: Successful Errors, Param Miner and Burp's own check logic, out-of-band confirmation practice, Caido,
  and the per-tool crawler numbers in the SoK.
- Everything marked skimmed rests on search summaries and vendor pages.
