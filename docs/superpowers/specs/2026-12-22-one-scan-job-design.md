# One scan job: design

Status: draft for the owner's approval, 2026-12-22. Code references are to `wp-72-dvwa-gaps` (PR #125).

## Intent and why

A scan should be the same scan however it is started: web UI, `bosun scan`, a schedule or the API. Today the engine
only tests a list of requests it is given. Turning a site into that list (`crawl_targets`, `shapes::group`, batching)
lives in the CLI (`crates/bosun/src/scan_cmd.rs`), so the UI can only scan typed URLs, and the published benchmark
numbers describe the CLI alone.

## Goals

- One implementation of "find what to test, then test it", in the engine.
- The UI, CLI, schedules and API send the same request and get the same targets.
- Defaults are defined once, in the engine. Clients send only what the user changed.
- A test fails when the UI and the CLI would test different things.

## Non-goals and anti-goals

- No new checks and no change to how a check judges an answer.
- No new dependency.
- Browser crawls with a login macro (WP-110) are not built here.
- Anti-goal: a second copy of target building in TypeScript.
- Anti-goal: the job widening the scope by itself.

## Approaches considered

- **A. Copy the CLI's logic into the web UI.** Little engine change; two copies that drift, and schedules gain nothing.
- **B. Move target building into the engine.** Scans can name a crawl or history requests as their source. Crawl and
  scan stay two steps that each client chains.
- **C. One scan-a-site job in the engine.** Crawl, build, group, test. The most work (phases, progress, stop); parity
  holds by construction and schedules re-crawl.
- **Chosen by the owner: C**, built in two slices with B as the first.

## The request

`POST /scan/scans` takes exactly one source. Everything else in the body (checks, strength, session, OAST and so on)
applies to all sources.

| Source | Meaning | Slice |
|---|---|---|
| `targets` | the list given, as today (1 to 2000) | exists |
| `from_crawl` | the id of a finished crawl | 1 |
| `from_flows` | ids of requests in the history | 1 |
| `site` | a start URL to crawl, or an API file to import, then test | 2 |

`site` holds: `url`, or `import` (`format`, `content`, `base_url`); and `browser`, `max_depth`, `max_pages`,
`crawl_concurrency`, `post_forms`, `respect_robots`, `exclude`, `samples_per_shape`, `group`. `headers`, `rate`,
`verify_tls` and `session` come from the outer body and apply to both phases.

## Slice 1: shared target building

- Move target building and grouping into one engine-side module. `from_crawl`, `from_flows` and the CLI all use it.
- Fix in that module:
  - `multipart` POST forms become targets (with `post_forms`). Text parts are tested by default; the upload check stays
    opt-in because it saves data.
  - A request's `Content-Type` is kept. `target_json` now drops any type other than JSON and URL-encoded, from both the
    type field and the headers, so imported XML and multipart requests lose it.
- UI: "Scan what was found" on the Spider page, and "Scan" on selected History requests.
- `post_forms` governs `from_crawl`. A request the user picked from History is used as it is, POST included; the menu
  item says how many of the chosen requests can change data.

## Slice 2: the site job

- **Phases.** A scan reports `phase`: `crawling`, `building`, `testing`. The existing states stay, so current API
  clients keep working.
- **Crawl.** The job starts an ordinary crawl, so it shows on the Spider page and records history; the scan detail
  carries its `crawl_id`. If both crawl slots are busy, the job waits.
- **Stop** ends whichever phase is running. **Pause** is refused while crawling (the crawlers cannot pause).
- **Size.** A site job passes all grouped targets to one scan. The CLI's batching and report merging are removed, and
  `max_requests` becomes a limit on the whole scan.
- **Nothing found.** A crawl that loaded no page fails the scan with the first page's error. It never reports
  "0 findings" for a site it did not see.
- **Visibility.** The scan detail lists the targets tested (method and URL) and what grouping left out.
  `bosun scan --trace` is built from this.
- **CLI.** `bosun scan` sends one `site` request and prints progress. It still adds the target's host to the scope,
  as today.
- **UI.** The Scans page leads with "Scan a site" (URL or API file, browser, POST forms, login). The URL list stays as
  an advanced option. A host outside the scope is refused with a button that adds it, which is audited as any scope
  change is.
- **Schedules** may hold a `site`, and re-crawl on each run. Stored schedules with `targets` keep working.
- **Run comparison.** Because a re-crawl can miss a page, a finding whose target was not tested in the newer run is
  shown as "not tested", never "fixed". Scan runs therefore store the tested targets (a new migration if needed).
- **Refused combination.** `browser` with `session` is an error that says why; `headers` work with both crawlers.

## Defaults

| Setting | CLI today | UI today | One default |
|---|---|---|---|
| Crawl depth / pages | 3 / 200 | 5 / 1000 | **5 / 1000** |
| POST forms | off | off | off (they can change data) |
| `robots.txt` | respected | respected | respected |
| Group look-alike pages | 3 per shape | none | 3 per shape |

The first row changes CLI behaviour: an unattended `bosun scan` of a large site will take longer. Release notes say so.

## Constraints

- `caller.require(Role::Tester)` on every new handler; every outbound request through `bosun_scope::Gate::check`;
  an audit entry for each job start, including each scheduled run.
- An imported API file is untrusted input: the existing importers parse it, with their limits. It is sealed with the
  queued request as the rest of the body is.
- `from_flows` and `from_crawl` drop targets outside the scope and say how many.
- `docs/openapi.json`, `web/src/lib/api-types.ts`, `docs/api.md` and `docs/threat-model.md` change with the behaviour.

## How we know it worked

- A test runs one test-bed site through `bosun scan` and through the UI (Playwright) and compares the tested targets.
- The target-building tests move with the code; each fix above gets a test that fails without it.
- `bench/run.py gate` passes: the benchmark goes through the same request, and no expected finding is lost. The bench
  passes `--post-forms --ignore-robots`; `docs/benchmarks.md` states that beside the numbers.

## Order

PR #125 merges first. Slice 1 and slice 2 are separate branches and pull requests.

## Left to the builder

Module and crate placement, event fields, the migration's shape, and the UI layout within the existing pages.
