# Scanning from CI with `bosun scan`

`bosun scan URL` crawls a site, runs the active checks over what it found, prints the findings, can write a SARIF
file, and sets the exit code from a severity threshold. It needs no UI and no account.

```sh
bosun scan https://staging.example.com --fail-on high --sarif bosun.sarif
```

## How it runs

- With no `--server`, it starts an engine inside the process: a throwaway data directory, listeners on loopback
  only, and the web UI is not served (only `/api/v1`). The engine is stopped when the scan ends. Give the global `--data-dir` to keep the
  project (flows and issues) instead.
- With `--server URL` (or `$BOSUN_SERVER` and `$BOSUN_TOKEN`, or `--profile`) it drives an engine you already run,
  through the API. The token needs the tester role. The target's host is added to that engine's scope; its other
  scope rules stay.
- The scope is the target URL's host and port (`--also-scope HOST` adds more). Every request goes through the
  scope gate, so nothing outside it is contacted. Requests of an import that are outside it are listed and
  skipped. A target on `localhost` or a private address also needs `--allow-private`.

## What is scanned

- A URL: it is crawled (`--max-depth`, `--max-pages`), and the pages, `GET` forms and (only with `--post-forms`)
  `POST` forms found become the targets. `--no-crawl` scans just the URL. The crawl obeys `robots.txt`; give
  `--ignore-robots` when you own the site and it disallows everything (DVWA does); if the start page cannot be loaded
  at all the command fails and says why. `--exclude TEXT` (repeatable) keeps the crawl away from URLs containing the text, such as a
  `logout` link that would end the session of a signed-in scan (`-H 'Cookie: ...'`).
- `--import FILE --import-format openapi|har|postman|burp|graphql|urls` scans the requests of an API definition or
  a recording instead; give `--base-url` when the file has no server. Imports are parsed by the same code as
  `bosun import`.
  Only reads (`GET`, `HEAD`, `OPTIONS`, GraphQL queries) are sent by default. `--post-forms` adds `POST`, `PUT`,
  `PATCH` and GraphQL mutations; `DELETE` and other methods need `--test-system`. What is held back is listed.
- `-H 'Authorization: Bearer ...'` adds a header to every request. Put secrets in CI secrets and pass them
  through the environment, not on the command line of a shared runner.
- `--strength low|medium|high`, `--check ID` (repeatable), `--max-requests N`, `--concurrency N` (requests
  the tests keep in flight, 4 unless given) and `--timeout SECONDS` bound the work.

**A test system.** By default no check saves data in the target. `--test-system` says it may: stored XSS, file upload,
blind XSS (with `--oast`), race conditions and the login checks below run too, and POST forms are sent. With `--check`, only the named checks
run. Never use it against data you want to keep. The audit log records it.

**Logins.** On a test system the login forms found are also tried for default credentials and for answers that tell
user names apart, on one login form of each server. The lockout check needs the second account's user name and, for a
signed-in scan, the scan's own, so it runs for scans started in the web UI or through the API with two logins
(`session` and `access.other_session`), not from `--header` and `--other-header`.

**Unlinked files.** `--discover` (on by default with `--test-system`; `--no-discover` turns it off) looks in the
directories of the crawled pages for names nothing links to: up to 2,000 requests per host, within `--max-requests`
and `--rate`. What it finds is tested like any page, and a backup, database dump or environment file that is served is
reported (`active-exposed-file`).

**Passive findings.** What the passive scanner sees on the scanned sites (cookie flags, headers, secrets in pages,
known-vulnerable components) is part of the result: printed, in `--json` under `passive`, in the SARIF report and
counted for `--fail-on`. `--no-passive` leaves it out. A pipeline with `--fail-on low` or `medium` may newly fail on
these.

## When the target pushes back or cannot answer

The scan reads every answer's status, and the summary on stderr (and `--json`) says what it saw: responses by status,
`429`, `503` and `Retry-After` counts, and the requests that got no answer.

- **Throttling.** A `429` (or a `503` with `Retry-After`) is never taken as a result. The request is sent again after
  a wait that follows `Retry-After`, and the scan halves the requests it keeps in flight to that host, then creeps
  back up after a run of good answers. A `502`, `503` or `504` alone is an answer like any other; it counts as
  overload only when a quarter of the host's recent answers are bad. A request still refused after four tries gives
  no answer, its unit is run again at the end with fewer requests at a time, and a unit that still cannot be
  verified is listed as `not verified`: its result, finding or not, rests on refused requests.
- **Targets that cannot answer.** When a target has answered everything with one status that means nothing is
  there (`404`, `403`, `405`...), or its plain request works but the probes are all rejected (an input filter or
  WAF), the rest of its points are skipped, every eighth one still runs as a spot check (the skip lifts if the
  target turns out to be alive), and the summary lists each skipped target with the reason. `--no-prune` tests
  everything anyway.
- **Points that ignore their value.** A point whose answer never changed, for the plain request, a quote, a double
  quote and a marker, is not given the boolean SQL injection, XPath and LDAP checks, which can only conclude from a
  page that changes. An input that is also quiet (below) still gets the LDAP error probes, whose brackets no earlier
  check sends. The summary counts these points (`--no-prune` tests them anyway).
- **A session that ends.** With a login (`session`), an answer that looks logged out (a `401`, a redirect to a login
  page, or whatever the login's expiry rule says) makes the scan sign in again and send the request once more. A scan
  that carries its own session (`--header 'Cookie: ...'`) has nothing to renew it with, so say what logged out looks
  like: `--logged-out-redirect /login`, `--logged-out-status 401` or `--logged-out-body 'Please sign in'`. Such an
  answer is never judged: it reaches no check and is not counted when deciding whether a target can answer. Its
  unit is run again at the end, and is listed as `not verified` if it still gets the login page. If 25 answers in a
  row look logged out, the scan stops and says the session ended. Without one of these flags nothing is judged,
  because a `401` is often a normal answer to a probe.
  Even without any of these, a scan given a `Cookie` or `Authorization` header asks one page that refuses strangers
  again at the end, and warns (`session_ended`) when it now refuses the scan too. The warning does not change the
  exit code, and pages with `logout` in their address are never used.
- **Logged-in text and a poll page.** `--logged-in-body 'Sign out'` names text every signed-in page has; a successful
  HTML page without it counts as logged out. That is a weaker sign than a login redirect, so a scan that signs in
  again for it takes the second answer as it comes, and remembers the page: an error page that never has the text
  does not cost a sign-in every time. When an answer lacks the text, the scan first asks the unmodified request: if
  that still has it, the probe only changed the page (a file include, an error) and the answer is ordinary, with
  no sign-in and nothing counted as lost. `--session-poll-url /account` (with `--session-poll-secs`, default 15) asks one
  page now and then with the scan's credentials; its answer is judged by the `--logged-out-*` or `--logged-in-body`
  rules, and a dead session found that way stops the probes at once, even when the probed pages look normal.
- **Anti-CSRF tokens.** A request with a token in a urlencoded form field, a query parameter (DVWA's `user_token` at higher levels), a top-level string of a JSON
  body, a multipart text part, or a header named like `X-CSRF-Token` / `X-XSRF-Token` (field names: `csrf`, `_token`,
  `user_token`, `authenticity_token`, `__RequestVerificationToken`, and similar) is sent with a token read from the
  page the request belongs to: an `<input>` of that name, else `<meta name="csrf-token">` (the request's
  `Referer`, else its own address). The page is read twice the first time: a token that stays the same is reused
  (and read again after a new sign-in); one that changes on every read is read before every post, and posts to that
  form go one at a time, because the server remembers only the latest token. A probe in the token field itself keeps
  its payload. A token the request also carries as a cookie (double submit: the same value in a `Cookie` and in the
  field or header) is read from the page's `Set-Cookie` and put into both. `--no-csrf-refresh` turns this off. The reads show up as `csrf token refresh` in `requests by check`.
- **After a new sign-in** the pages that lead to a post are visited, oldest first: the page it came from (its
  `Referer`), the page that one came from when it is also a scan target, and so on up to four pages. So an app that
  keeps "you have seen the form" or a wizard step in the session finds it there. It follows the targets' own
  `Referer`s; it does not click through the crawl.
- **A finding is run again before it counts.** A finding a check made only from what a page said (a bare `500` on a
  quote, a boolean difference, a delay, a redirect) is held until the point's checks are done; then its check runs
  once more with new payloads and markers, and the finding stands only if the second run finds it too. Findings
  that are certain (an error message read back, a reflected script, a callback) are not run again. A second run the
  host throttled, or that sent nothing, says nothing and the finding stands. Dropped ones are listed in the summary
  (`dropped, not found again on a second run`); `--no-reverify` reports the first run as it was.
- **What a form field is.** A target from a crawled form carries each field's input type. A button's label (`submit`,
  `button`, `image`, `reset`) and a hidden anti-forgery token get no injection check (`fixed_points` in the summary);
  a checkbox, radio or `select` is tested like any other field (a server need not check the value against the list)
  except for the XPath and LDAP true/false conditions, where only the error probe is sent (`choice_points`;
  `--no-prune` turns this off). Any other hidden field, and anything the scan was given without a form, is tested in
  full. The API takes the same as `fields` on a scan target.
- **A failure with no message needs a control.** A bare `500` on an odd quote only counts when a value with characters
  that mean nothing to SQL (`^~`) does not fail too; a handler that rejects every odd input is not an injection.
- **Report limits.** `--min-confidence firm|certain` leaves out findings the checks are less sure of (counted in
  the summary, never silently); `--max-per-check N` stops a check at N findings and counts the rest by check, so a
  false-positive storm cannot bury a report. Both are off by default.
- **A quiet input gets a shorter set of tests.** An input is quiet when the first probes changed nothing, the value
  did not come back and nothing failed. At medium strength it gets fewer command injection, path traversal and code
  injection payloads (`quiet_points` in the summary); one that reacts part-way gets the full set from then on.
  `--no-prune` turns this off.
- `requests by check` in the summary shows which checks cost the most requests.

## Access control

With `--header` (the scan is signed in) a crawled site is crawled once more with no credentials. Requests only the
signed-in crawl was answered are replayed without a login, and `active-missing-auth` reports those answered the same.
`--other-header` adds a second account, preferably one with fewer rights: what neither it nor a visitor was shown is
replayed as it, for `active-broken-access`.

```bash
bosun scan https://app.example/ -H 'Cookie: sid=ADMIN' --other-header 'Cookie: sid=USER' \
  --owner-marker admin@example.com --exclude logout
```

- `--owner-marker` is text belonging to the first account. A finding whose answer to the other identity holds it is
  `firm`; otherwise it is `tentative`.
- Only `GET` and `HEAD` are replayed (`POST`, `PUT`, `PATCH` with `--test-system`; `DELETE` never).
- Not reported: pages with a password field, pages that answer the same for a made-up identifier, static files.
- Access checks run before the attacks, count against `--max-requests` and follow `--rate`.
- Not replayed: an address that carries a session (`?sid=...`, `;jsessionid=`).
- Not tested: a page linked from nowhere the first account's crawl went; anything, when the visitor's crawl stops at
  `--max-pages` (raise it); the second account, when its crawl does or its session does not work. Each is said.
- `--no-access-checks` turns it off. A login macro (`session`) can be used through the API; the command line takes
  headers.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No finding at or above `--fail-on` (default `high`; `none` never fails on findings) |
| 1 | Error (bad arguments, no engine, unreadable file) |
| 2 | A finding at or above `--fail-on` |
| 4 | The scan did not finish (failed, stopped or timed out) and nothing reached the threshold |

The exit code looks at the findings of this scan, and so does the SARIF file (`GET /issues/report?scan=ID`): older
issues of the project and the passive scanner's findings on the scan traffic are not in it.

Progress lines go to stderr (`--quiet` turns them off) and findings to stdout. `--json FILE` writes the scan
result. The engine also sends `scan_started`, `scan_progress` (at most four a second) and `scan_done` events on
`/events`, which is what a UI watches and what `bosun scan` waits on (it polls only if the stream is lost).

## GitHub Actions

```yaml
name: dast
on:
  pull_request:
  schedule: [{ cron: "0 3 * * *" }]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - name: Start the app under test
        run: docker compose up -d --wait   # your own service, on http://localhost:8080
      - name: Scan
        run: |
          docker run --rm --network host -v "$PWD:/out" -w /out \
            bosun:latest scan http://localhost:8080 --allow-private \
            --fail-on high --sarif /out/bosun.sarif
      - name: Upload to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: bosun.sarif
```

The container runs as a non-root user (65532): make the mounted directory writable for it, or write the SARIF
file under `/tmp` and copy it out another way. To scan with a binary instead of the image, download or build
`bosun` and run the same `bosun scan` line. CI runs the GitHub Actions line above with the built image against the
testbed on every change (`image` job in `.github/workflows/ci.yml`); the GitLab recipe is the same command and is not run. Only scan systems you own or are allowed to test.

## GitLab CI

```yaml
dast:
  stage: test
  image:
    name: bosun:latest          # your registry's path for the image
    entrypoint: [""]
  services:
    - name: $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
      alias: app
  script:
    - /usr/local/bin/bosun scan http://app:8080 --allow-private --fail-on high --sarif gl-bosun.sarif
  artifacts:
    when: always
    paths: [gl-bosun.sarif]
```

The distroless image has no shell, so each CI step has to call `bosun` directly (`entrypoint: [""]` and a single
command, as above). Where a service in the same job is reached by a private address, `--allow-private` is needed.

## Container use

```sh
docker run --rm bosun:latest scan https://staging.example.com --fail-on medium
docker run --rm -v "$PWD:/work" bosun:latest scan --import /work/openapi.yaml \
  --base-url https://staging.example.com
```

The image's entrypoint is `bosun`, so the arguments are the arguments of `bosun scan`. The scan engine needs no
volume: its data lives in `/tmp` for the length of the run.
