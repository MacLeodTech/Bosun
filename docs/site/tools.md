# Tool tour

Each panel in the web UI, grouped by what you are trying to do. Everything here is also reachable from the CLI or the
[API](../api-reference.md); the [migration guide](../migration.md) lists the CLI command for each panel and the Burp or
ZAP feature it replaces.

## Capture

- **The proxy** records HTTP/1.1 and HTTP/2, intercepts HTTPS with the per-install CA, and records WebSockets message
  by message. It handles streaming responses, upstream HTTP and SOCKS5 proxies, and passes pinned hosts through
  untouched. See [Configuring the proxy](proxy-and-ca.md).
- **Open browser** (in Settings) launches a browser with its own profile that already uses the proxy and trusts the CA.
- **Intercept** holds requests or responses so you can edit them as raw text, then forward or drop them.
- **Match & replace** rewrites request or response first lines, headers and bodies on the way through, literally or
  with a regex.

## Look

- **HTTP history** keeps every message, with full-text search, sorting, colour highlights and tags. It stays fast on
  millions of rows. The [query language](../query-language.md) filters it.
- **Request / response** shows a message as raw text, headers, hex or rendered, and keeps the original next to an
  edited one.
- **Findings** lists the comments, scripts, links, forms and parameters found in a message. **Host analysis** counts
  the distinct endpoints and parameters of a host across the whole history, and **Technology** lists the products and
  versions seen, with known vulnerabilities where Bosun has an advisory for them.
- **Target** holds the site map and the scope editor. The scope also has a name and a colour, shown in the header.

## Probe by hand

- **Repeater** sends a request byte for byte over HTTP/1.1 or HTTP/2 (or over HTTP/3, well-formed requests only, to an https target), in saved tabs, with optional connection reuse,
  single-packet batches and a response diff.
- **Decoder** encodes, decodes, compresses and hashes in chains, with a smart-decode that guesses. `bosun decode` does
  the same offline.
- **Comparer** diffs two items. **Organizer** keeps requests you want to come back to, with a status and a note.
- **Sequencer** judges the randomness of tokens such as session IDs.
- **Import** brings in HAR, Burp "save items" XML and API definitions as Repeater tabs, after a dry-run preview.

## Automate

- **Intruder** runs attacks over marked positions with payload lists (sniper, battering ram, pitchfork, cluster bomb).
- **Spider** crawls a site; a browser crawl follows links that scripts build.
- **Discover content** tries wordlist entries against a base URL, learning what "not found" looks like first so a page
  that answers 200 to everything is not reported.
- **Scans** runs the active and passive checks you pick against in-scope targets. **Checks** is where you add your own
  ([Writing checks](writing-checks.md)), and `bosun scan` runs the scanner from CI ([Scanning from CI](../ci.md)).
- **Recorded logins** has Bosun's browser sign in to a login page with a password from the vault, then turns the requests
  into a login macro you can review, edit and save. The password is never shown or stored: the macro holds a vault
  placeholder.
- **Access matrix** replays recorded requests as each of your accounts and as nobody, to find access-control gaps.
- **OAST** catches out-of-band callbacks (blind injection, server-side request forgery) using Bosun's own
  `bosun-lookout` server or an interactsh server.

## Keep track and report

- **Issues** collects what the checks found, grouped and filterable. `bosun report` writes HTML, JSON, SARIF, JUnit or
  Markdown, with secrets redacted unless you ask otherwise, and `bosun issue push` files one in GitHub, Jira or
  Linear.
- **Projects** saves, exports, imports and backs up your work.
- **Vault** stores named secrets (passwords, tokens, API keys) for scans and tools to use by name. They are sealed with
  the data key and never sent back to the page; you see only a masked hint.
- **Settings** has a list of sections down its left side (appearance, shortcuts, proxy, browser, certificates,
  trackers, plugins, tokens, password, second factor). Admins manage users and tokens here.

Panels can be arranged in the workspace as you like, and a request can be sent from one to another from the History
menu. [Finding your way around](desktop-and-cli.md#finding-your-way-around) covers the rail, the header and the
shortcuts.
