# Writing checks

A **check** is a small YAML document that says "report an issue when a recorded response looks like this". Bosun's
passive scanner runs every check on each flow the proxy records, next to the built-in ones, and what it finds shows
up in the Issues panel. A check is data, not code: it cannot run anything, send a request or read a file, so you can
paste one from a colleague without trusting them.

> **What works today.** You can add, edit, disable and delete your own **passive** checks, in the Checks panel or
> over the API. The language also has a `requests:` section for active checks, and the loader accepts it, but no
> scan engine runs YAML active checks yet and the server refuses to store them. See
> [Active checks](#active-checks-not-yet-runnable) below.

## Your first check

Open the **Checks** panel, press **Add check**, and replace the template with this:

```yaml
version: 1
id: debug-banner
info:
  name: Debug banner in a response
  severity: low
  description: The page prints a debug banner, so debug mode is on.
  remediation: Turn debug mode off in production.
passive:
  matchers:
    - type: word
      part: body
      words: ["DEBUG MODE ON"]
```

Press **Validate** to see whether the text loads (it names the problem when it does not), then **Save**. Roles: a
viewer can read the list, a tester can add, change, enable, disable and delete checks. Every change is written to
the audit log.

A new or changed check applies to traffic recorded **from then on**. To apply it to what is already in the history,
press **Rescan history** (`POST /api/v1/issues/rescan`). Matching is the same either way.

An issue found by your check has your check's `id` as its rule, `info.name` as its title, and `info.description` as
its detail. There is one issue per check, origin (scheme, host and port) and path; the query string is ignored, and
a repeat is counted on the same issue rather than listed again.

## The document

| Field | Required | Notes |
|---|---|---|
| `version` | yes | Must be `1`. A different number is refused: `unsupported check version 2 (this build reads version 1)`. |
| `id` | yes | 1 to 64 characters of `a-z`, `0-9` and `-`, not starting with `-`. It must not be the id of a built-in check. |
| `info` | yes | See below. |
| `source` | no | Where an imported or ported check came from: `origin` (required), `id`, `author`, `license`, `notice`. Kept so licences travel with the check. |
| `passive` | one of these two | Matchers over a recorded response. |
| `requests` | one of these two | Active checks. Not stored by the server yet. |

A check has **exactly one** of `passive` and `requests`; both is refused with "a check has either `passive` or `requests`, not both". **Unknown fields are errors** (the message says `unknown field` and names it), so a typo such as `matcher:` can never silently disable a check.

`info`:

| Field | Notes |
|---|---|
| `name` | Required, 1 to 200 characters. The issue's title. |
| `severity` | Required: `info`, `low`, `medium` or `high`. |
| `confidence` | `tentative`, `firm` or `certain`. Default `firm`. Use `tentative` when the pattern can be a false positive. |
| `description`, `remediation` | Text, each up to 8192 characters. |
| `cwe` | Up to 16 numbers, for example `[209]`. |
| `owasp` | Up to 16 strings, for example `["A05:2021 Security Misconfiguration"]`. |
| `tags`, `reference` | Up to 32 tags and 16 reference links. |

## Matchers

`passive.matchers` is a list (1 to 32). Each matcher has a `type` and the fields that type allows. A field that does
not belong to the type is an error, not ignored.

| `type` | Fields | Holds when |
|---|---|---|
| `word` | `words` (1 to 64) | A word occurs in the part, as plain text. Case matters unless `case-insensitive: true`. |
| `regex` | `regex` (1 to 64), the look-around fields below | A regular expression matches in the part. |
| `status` | `status` (1 to 64 codes from 100 to 599) | The response status is one of them. |
| `size` | `min` and/or `max` | The part's length in bytes is within the range. |

Fields every matcher can have:

- `part`: which part of the message to look at. `body` (the default), `header` (the status line and headers),
  `all` (headers and body; `response` is an alias) or `request` (the request as the proxy saw it). `status` ignores
  it. `interactsh_protocol` and `interactsh_request` are for active checks only.
- `condition`: `or` (the default) or `and`, for how several words or regexes in one matcher combine. `or` needs one
  to match, `and` needs all.
- `negative: true`: the matcher holds when the test **fails**. "The response has no `Content-Security-Policy`
  header" is a negative word matcher.
- `case-insensitive: true`: for words and regexes.
- `name`: a label for yourself.

`passive.matchers-condition` (`or` by default, or `and`) says how the matchers combine: `or` reports when any matcher
holds, `and` when all do.

Patterns are at most 2048 characters. A word or pattern that is empty, or a document over 256 KiB, is refused.

### Regular expressions

Regexes use the Rust [`regex`](https://docs.rs/regex) syntax: no back-references and no look-around inside the
pattern, in exchange for matching in time linear in the size of the text, so a hostile response cannot make a check
hang. A compiled regex is capped at 1 MiB, and a bad one is reported as `bad regex: ...` by **Validate**. Flags go
inline: `(?i)` for case-insensitive, `(?s)` so `.` matches a line break.

Because the pattern cannot look around, a regex matcher has four fields that do it around each match. Each is a list
of regexes, tested against up to 2048 bytes next to the match:

| Field | The match counts when |
|---|---|
| `followed-by` | each pattern matches **immediately** after it (anchored at the start of the following text) |
| `not-followed-by` | no pattern matches immediately after it |
| `preceded-by` | each pattern matches ending **immediately** before it |
| `not-preceded-by` | no pattern matches immediately before it |

They are valid only on `regex` matchers. This check reports a script loaded from another host without an
`integrity` attribute; the match is `<script`, and the attributes that follow decide:

```yaml
version: 1
id: external-script-without-integrity
info:
  name: Script from another host without an integrity attribute
  severity: low
  confidence: tentative
passive:
  matchers:
    - type: regex
      part: body
      case-insensitive: true
      regex: ['<script\b']
      followed-by: ['[^>]*\ssrc\s*=\s*["'']?(?:https?:)?//']
      not-followed-by: ['[^>]*\sintegrity\s*=']
```

### Looking at what is stored

Matching reads the response as it was recorded.

- A body with a `Content-Encoding` other than `identity` (gzip, brotli, ...) cannot be read as text, so a matcher on
  `body` or `all` **never matches** on it, negative or not: not knowing is not the same as not finding. Header,
  request and status matchers still work, and so does `size`, which measures the stored (compressed) length.
- At most the first 1 MiB of a body is searched.
- A response that was not recorded (no response yet) is skipped.

A `size` matcher is how you test for "a very long error page":

```yaml
version: 1
id: large-error-page
info:
  name: Large server error page
  severity: info
  description: A 500 page of more than 5000 bytes often carries a stack trace or a template dump.
passive:
  matchers-condition: and
  matchers:
    - type: status
      status: [500]
    - type: size
      part: body
      min: 5000
```

### Combining matchers

"An HTML page answered 200 and has no `Content-Security-Policy` header":

```yaml
version: 1
id: html-without-csp
info:
  name: HTML page without a Content-Security-Policy
  severity: info
  confidence: tentative
  cwe: [693]
passive:
  matchers-condition: and
  matchers:
    - type: status
      status: [200]
    - type: word
      part: header
      words: ["Content-Type: text/html"]
      case-insensitive: true
    - type: word
      part: header
      words: ["Content-Security-Policy"]
      case-insensitive: true
      negative: true
```

A negative matcher is part of the `and` like any other, so all three must hold.

## Extractors

An extractor takes a value out of the response and puts it in the issue's detail (`Extracted: name=value`), so a
reviewer sees the value without opening the flow. They run only when the matchers hold.

```yaml
version: 1
id: apache-version
info:
  name: Apache version in the Server header
  severity: info
  cwe: [200]
passive:
  matchers:
    - type: regex
      part: header
      regex: ['Server: Apache/[0-9.]+']
  extractors:
    - type: regex
      part: header
      regex: ['Apache/([0-9.]+)']
      group: 1
      name: version
```

- `type: regex`: `regex` (the patterns) and `group` (the capture group to take, `0` for the whole match; it must
  exist in each regex). `part` is as for matchers.
- `type: kval`: `kval` is a list of header names; the value of each such header is taken. An underscore in a name
  stands for a hyphen, so `content_type` reads `Content-Type`.
- `name` labels the value. At most 16 extractors; at most 8 values are kept, each cut to 120 characters.

## Limits and what happens when you break them

| Limit | Value |
|---|---|
| Size of the YAML document | 256 KiB |
| Matchers / extractors per check | 32 / 16 |
| Words or regexes per matcher | 64 |
| Length of a word or pattern | 2048 characters |
| Compiled size of a regex | 1 MiB |
| Body bytes searched | first 1 MiB |
| Evidence ranges kept per hit | 16 |

Mistakes are refused when the check is validated, not when it runs, and the message says what to change, for
example `id must be 1 to 64 characters of a-z, 0-9 and '-', not starting with '-'`. A stored check that later stops
loading (after an upgrade changes a rule, say) is skipped with a warning in the server log and the others still run.

## Testing a check

1. **Validate** in the Checks panel (or `POST /api/v1/checks/validate`, which needs the tester role).
2. Save it, then browse a page that should trigger it through the proxy, or press **Rescan history** if you already
   have a flow that should. The finding is in the Issues panel with the matched text highlighted in the response.
3. Open a page that should **not** trigger it and check nothing appears. Write both: a check without a flow it must
   leave alone is half a test.

The built-in checks live in the repository as YAML in `crates/bosun-checks/src/builtin/`; they are the best
worked examples, including `sri-missing.yaml` (look-around) and `sql-error-disclosure.yaml` (several regexes).
Every one of them has a positive and a negative fixture in the test suite, and so do the examples on this page.

## Active checks (not yet runnable)

The language defines `requests:` for active checks: a list (up to 8) of requests the scan engine would send, each
with its own `matchers`.

```text
requests:
  - method: GET
    path: ["{{BaseURL}}/.git/config"]
    matchers: [{type: word, words: ["[core]"]}]
```

Paths must start with `{{BaseURL}}`, `{{RootURL}}` or `/`, so a check cannot pick another host; the known
variables are `BaseURL` and `RootURL` (the target's `scheme://host:port`), `Hostname`, `Host`, `Port`, `Scheme` and
`interactsh-url`. A check with `requests` is stored like any other (`POST /api/v1/checks`) and runs in an active
scan: once for each origin the scan reaches, with every request going through the scope gate like any other request
from a tool. With no checks named, every enabled stored active check runs; name its `id` in `checks` to run only it.

`{{interactsh-url}}` is a fresh host on the scan's out-of-band (OAST) server, one per request. Matchers with
`part: interactsh_protocol` (`dns`, `http` or `smtp`) or `interactsh_request` are matched against the call the target
makes to that host, which may come well after the answer; the finding is reported when it does. A check that uses
`{{interactsh-url}}` or an interactsh matcher needs an OAST server in the scan and is skipped without one (naming it
then is an error).

```text
requests:
  - method: GET
    path: ["{{BaseURL}}/fetch?url=http://{{interactsh-url}}/"]
    matchers: [{type: word, part: interactsh_protocol, words: ["http"]}]
```

The `bosun-checks` library can also convert a subset of Nuclei templates into this language (and refuses by name
any feature it cannot convert, such as `raw` requests, `payloads`, `dsl` or `flow`, rather than dropping it). There
is no command or screen for importing them yet.
