# Moving to Bosun from Burp Suite or OWASP ZAP

This page is for someone who already knows Burp Suite or ZAP. It maps the concepts you know to Bosun's, shows how to
bring your recordings and API definitions across, and lists what behaves differently. Where Bosun cannot do
something yet, the page says **not supported yet**; nothing here describes a feature that is not in the repository.

"Burp Suite" and "ZAP" are names of other projects, used here only to say which tool a format or habit comes from.
Bosun is not affiliated with either, and the project files and settings of those tools are not read by Bosun (see
[What you cannot import](#what-you-cannot-import)).

## The short version

- Bosun is an engine with an API; the web UI, desktop app and CLI are all clients of it. You sign in even on
  localhost. See [The desktop apps and the CLI](site/desktop-and-cli.md).
- **Nothing is in scope until you say so.** An empty scope list means "no target", not "everything", and every tool
  request passes the scope gate.
- Recordings (HAR, Burp "save items" XML) and API definitions (OpenAPI, GraphQL, Postman, URL lists) become
  **Repeater tabs**. Importing sends nothing.
- Active checks run only when you start a scan. Some riskier ones also need to be named.
- There is no extension store. Custom checks are a small YAML language; a WebAssembly plugin host is planned and
  is not built yet.

## Concept mapping

| You know | In Bosun | Notes |
| --- | --- | --- |
| Proxy listener | `bosun serve` proxy, default `127.0.0.1:8080` | [Configuring the proxy and installing the CA](site/proxy-and-ca.md). Your browser trusts Bosun's own CA, not another tool's. |
| Proxy history / History tab | **History** panel and `bosun history list\|search\|show\|export` | Filters use a typed [query language](query-language.md) (`host:example.com status:4xx -ext:png login`). |
| Intercept | **Intercept** panel, `bosun intercept` | Off at start. |
| Match and replace / session rules for headers | **Rules**, `bosun rules get\|set\|import` | Rules are a JSON array in Bosun's own shape. There is no converter from another tool's rules. |
| Target scope / contexts | **Scope**, `bosun scope get\|set\|add` | Include and exclude rules: scheme, host glob, port and a path regex. See [Scope](#scope). |
| Site map | Built from the history and the Spider (`bosun crawl run`) | |
| Repeater | **Repeater** tabs, `bosun repeater send TARGET FILE` | Imports land here. HTTP/2 with `--http2`. |
| Intruder | **Intruder**, `bosun intruder run PLAN` | Attack types: sniper, battering ram, pitchfork, cluster bomb. Positions are marked `§value§`. |
| Decoder | **Decoder**, `bosun decode` (works offline) | |
| Comparer, Organizer | **Comparer** and **Organizer** panels | No CLI for them. A Logger-style view is History with `--source` filters (`proxy`, `repeater`, `intruder`, ...). |
| Burp Collaborator / ZAP OAST add-on | **OAST**: the self-hostable `bosun-lookout` server, or an interactsh server | `bosun oast status\|set\|payload\|poll\|callbacks`. The server address must be in scope. |
| Passive scanner | Passive checks over recorded traffic | Findings appear in the Issues list. |
| Active scanner / Active Scan / policies | `bosun scan`, the **Scan** panel, `POST /scan/scans` | You pick checks (`--check ID`, `--strength`), not a policy file. See [Active checks](#active-checks-are-opt-in). |
| Spider, AJAX Spider | `bosun crawl run`, and `bosun crawl browser` for script-built links | The browser crawl needs a Chromium-based browser (`bosun install-browser` can fetch one). |
| Scan from CI (headless, automation framework) | `bosun scan URL --fail-on high --sarif FILE` | [Scanning from CI](ci.md). No automation-plan YAML. |
| Session handling rules, login macros | A `session` object on `POST /scan/scans` and `POST /crawl/crawls` | Details below. **Not supported yet** as a CLI flag or as an imported file. |
| Multi-account access testing (Autorize-style) | **Access matrix**, `POST /auth-matrix` | Replays recorded requests as each account and as nobody. |
| Scheduled scans | `bosun schedule add\|list\|run` | |
| Extensions (BApp Store, ZAP Marketplace) | None. Custom checks in YAML (**Checks** panel, `/checks`) | Plugins: **not supported yet** (WP-61, WP-62). |
| Project file (`.burp`) / session (`.session`) | A Bosun project: `<name>.bosun` in the data directory | `bosun project export\|import\|backup`. Only Bosun's own files. |
| Reports | `bosun report --format html\|json\|sarif\|junit\|markdown` | Secrets are redacted unless `--no-redact`. |
| Issue tracker add-ons | `bosun issue push ID` for GitHub, Jira or Linear | An admin saves the tracker settings first. |

## Getting your data in

`bosun import` talks to a running engine, so start one and sign in first:

```sh
bosun serve                                  # in one terminal; first run prints a one-time setup code
bosun login --server http://127.0.0.1:8090   # saves an API token in a profile
```

Importing needs the tester role. The import is audited. The web UI has an **Import** panel with the same dry-run
preview. The command is:

```sh
bosun import FORMAT [FILE] [--base-url URL] [--dry-run] [--json]
```

`FORMAT` is one of `openapi`, `graphql`, `postman`, `har`, `urls`, `burp`. A missing `FILE`, or `-`, reads stdin.
Add `--dry-run` first: it prints what would be imported, the hosts the requests go to, and why entries were skipped,
and saves nothing. Check those hosts against your scope before you send anything.

Limits that apply to every format: input up to 32 MiB, at most 2000 requests per import (the rest are counted and
dropped), request bodies up to 1 MiB, and at most 500 Repeater tabs in a project. The parsers refuse XML entity
declarations and bound nesting depth.

### From Burp Suite

In Burp, select items in the Proxy history (or the site map), choose "Save items" and keep the XML format. Then:

```sh
bosun import burp items.xml --dry-run
bosun import burp items.xml
```

- Each item's request becomes a Repeater tab (base64 or plain-text requests are both read).
- The recorded **responses** are not stored by the CLI. To keep them as history flows with source `import`, send
  `store_responses: true` to `POST /import` (see [the API](api-reference.md)). Nothing is sent to the target either way.
- To scan the same recording instead of just loading tabs:
  `bosun scan --import items.xml --import-format burp --base-url https://target.example`.

### From ZAP, or any proxy that exports HAR

Export the history as HAR 1.2 and import it:

```sh
bosun import har session.har
```

Only the requests become tabs; the HAR responses are stored only through the `store_responses` option of the API, as
above. Scanning a recording works the same way: `bosun scan --import session.har --import-format har`. Only its reads
are sent unless you add `--post-forms` (writes) or `--test-system` (`DELETE` too).

ZAP's own session file, contexts and automation-framework plans are **not supported yet** (see below).

### API definitions

| Format | Command | Notes |
| --- | --- | --- |
| OpenAPI 3.x, Swagger 2.0 (JSON or YAML) | `bosun import openapi api.yaml` | `--base-url` overrides the server in the file; use it when the file has none. |
| GraphQL introspection result (JSON) | `bosun import graphql schema.json --base-url https://api.example.com/graphql` | `--base-url` is required. |
| Postman collection (v2.x) | `bosun import postman collection.json` | |
| One URL per line | `bosun import urls urls.txt` | |

To fetch a GraphQL schema live instead of from a file, use `POST /import` with `format: "graphql"` and
`introspection_url`. That request goes through the scope gate, so an out-of-scope endpoint is refused. The CLI has no
flag for it yet.

### Your own projects

Bosun's `project import` only reads a project exported by Bosun:

```sh
bosun project export NAME --out NAME.bosun
bosun project import NAME.bosun --name NAME
```

The file is checked and rebuilt into a new project, never opened in place. It refuses while a running Bosun has the
project open.

### What you cannot import

All of these are **not supported yet**:

- Burp project files (`.burp`), Burp user and project option JSON, and Burp's scope configuration.
- ZAP session files, contexts, scan policies and automation-framework YAML.
- Burp or ZAP scanner issues and reports. You re-scan instead.
- Match-and-replace rules, session-handling rules and macros from either tool. Write them again as Bosun rules, or as
  a `session` login (below).
- Burp extensions and ZAP add-ons.
- Saved Intruder attack configurations. Write a plan file (below).
- Wordlists are not "imported"; point `api.wordlist_dir` at a directory such as SecLists and use the `wordlist`
  payload source.

Because HAR, Burp XML, OpenAPI and the rest are the only on-ramps, the practical way to bring history across is to
export it from the old tool in one of those formats.

## Recreating your set-up

### Scope

Set the scope before you send anything. Quick form:

```sh
bosun scope add app.example.com
bosun scope add '*.example.com' --scheme https
bosun scope add admin.example.com --exclude
bosun scope get
```

Or replace it from JSON (`bosun scope set scope.json`):

```json
{ "include": [{ "host": "app.example.com", "scheme": "https", "port": 443, "path": "^/api/" }],
  "exclude": [{ "host": "app.example.com", "path": "^/api/logout" }] }
```

A host glob `*.example.com` matches one level of sub-domain; add a rule per level. There is no "everything" scope.
Rules do not reach loopback or private addresses unless you pass `--allow-private` (or `allow_private` in the JSON),
so a public name that resolves to `127.0.0.1` or a cloud metadata address is refused.

### Intruder

Burp's Intruder is saved in the project; Bosun's takes a plan file, the JSON body of `POST /intruder/attacks`:
`scheme`, `host`, `port`, `request` (base64, with `§` around each position), `attack_type` and `payload_sets`.
Run it with `bosun intruder run plan.json --format csv`, and filter the stored results with a history query, for
example `--query 'status:5xx'`. The request template can also come from a `request_file`. The UI builds the same
plan for you: send a request from History to Intruder, mark positions, choose payloads.

### Sessions and macros

Burp's session-handling rules and ZAP's authentication contexts have one Bosun counterpart: a `session` on a scan or
crawl. It is a login request (which may name credentials in the vault as `{{vault:ID}}`), what to keep from the
answer (`cookies`, a regex on the body, or a response header, sent as a header on later requests) and when the
session has ended, so Bosun signs in again. It is set in the API (`POST /scan/scans`, `POST /crawl/crawls`; see the
[API reference](api-reference.md)) and in the UI. `bosun scan` has no flag for it: it takes `-H 'Authorization: Bearer ...'`
for a fixed header. Recorded browser logins and token-refresh calls are **not supported yet**. Macros that run
arbitrary request sequences, as in Burp, do not exist; the login is one request.

### Extensions

There is no store and no way to load code written for another tool. What exists instead:

- Custom checks in a YAML check language (Checks panel, `/checks`; a subset of Nuclei-style templates), validated and
  fuzzed.
- Request and response transforms through Rules.
- Plugins as WebAssembly modules: **not supported yet**.

Keeping extension code out is deliberate: see the [threat model](threat-model.md).

### Reports

`bosun report -f html -o report.html` writes a report with no script in it. `json`, `sarif`, `junit` and `markdown`
are the other formats, and `bosun scan --sarif FILE` writes SARIF directly. A Burp or ZAP report cannot be converted.

## What behaves differently

### The scope gate

Every request a tool sends (Repeater, Intruder, scans, crawls, an introspection fetch, OAST) goes through one gate that
checks the scope, a kill switch and a per-host rate limit, then connects to the address it resolved itself. The
differences you will notice:

- A tab imported from a file can name any host, and imports never send. When you send it, an out-of-scope host gets a
  refusal (`bosun repeater send` exits 3). Check the `hosts` list of `bosun import --dry-run`.
- Intruder refuses out-of-scope targets with no override, and scans only reach the hosts in the scope. The Repeater has an out-of-scope policy setting for
  manual sends; it never lifts the loopback and private-address rules.
- `bosun scan URL` puts the URL's host and port in the scope itself; `--also-scope HOST` adds more. A target on
  `localhost` or a private address also needs `--allow-private`.
- Traffic you proxy through the browser is not blocked by scope: the proxy forwards what your browser asks for and
  records it. Scope controls what Bosun's own tools send, and what the History shows with `--in-scope`.

### Active checks are opt-in

Nothing probes a target until you start a scan (or run Intruder, the Spider, discovery, or the OAST tools). Within a
scan:

- Most active checks run by default; `--check ID` (repeatable) limits it, `--strength low|medium|high` changes how
  many insertion points and probes it uses, and `--max-requests N` caps it (the default is no limit).
- Checks that change state or can disturb the target (stored XSS, file upload, the race check, prototype pollution,
  request smuggling, DOM and client-side desync checks, SQL-injection fingerprinting) run **only when you name them**.
  `GET /scan/checks` lists every id and flags the destructive ones.
- `bosun crawl` and `bosun scan` submit POST forms only with `--post-forms` or `submit_post_forms`.
- Blind checks need an OAST server (`--oast-url`, `--oast-key`); without one they do not run.

### No extension store

See [Extensions](#extensions). Nothing is downloaded and executed on your behalf. Check feeds and advisory feeds are
signed.

### Other differences worth knowing

- **Accounts and tokens.** The UI needs a login; scripts use API tokens with a role (viewer, tester, admin).
  Anything that changes scope, rules, accounts or tokens is written to an audit log (`bosun audit`).
- **Target content is never rendered in the UI's origin.** The UI shows messages as text; it does not render a
  target's page inside its own origin, so there is no browser-rendered response tab.
- **Secrets are redacted** in reports and in anything that leaves Bosun (tracker pushes, exports) unless you ask
  otherwise.
- **Projects** are SQLite-based files in the data directory, with the data key kept separately.
- **Memory** is capped by `proxy.memory_budget_mib`, which defaults to half a container's limit.

## Keyboard shortcuts

The shortcut map is built in: press `?` outside a text field, or open the command palette (`Ctrl+K`) and type
"Keyboard shortcuts". A few that matter when you arrive from another tool:

| Action | Bosun | Burp's usual key |
| --- | --- | --- |
| Command palette | `Ctrl+K` | none |
| Send to Repeater | `Ctrl+R` | `Ctrl+R` |
| Toggle interception | `Ctrl+Alt+I` | `Ctrl+T` (the browser keeps this one, so Bosun uses another) |
| Add host to scope | `Ctrl+Shift+S` | no default |
| Focus pane 1 to 9 | `Alt+1` to `Alt+9` | no equivalent |
| Move the tab between panes | `Ctrl+\`, `Alt+Shift+Arrow` | no equivalent |

Burp's keys are quoted from memory of its defaults and may differ by version. Send to Intruder, Decoder and the other
"send to" actions are in the command palette and the context menu, with no default shortcut. Shortcuts that a browser
or the desktop webview keeps for itself are not used.

## A first hour

1. `bosun serve`, create the admin with the setup code, install the CA ([proxy and CA](site/proxy-and-ca.md)).
2. `bosun scope add` your target.
3. Import what you have: `bosun import har session.har --dry-run`, then without `--dry-run`.
4. Open the tabs in the Repeater, or run `bosun scan --import session.har --import-format har` against a staging copy.
5. `bosun report -f html -o report.html`.
