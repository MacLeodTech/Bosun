# Threat model

Bosun is an intercepting proxy and DAST toolkit. Its whole job is to process hostile input: every response
from a target, every page the user browses through the proxy, and later every scan result is attacker-controlled.
This document says what is protected, from whom, and how. Code comments refer back to it.

## What is being protected

1. **The CA private key.** Whoever holds it can impersonate any site to any browser that trusts the CA.
2. **The user's session with the UI/API.** It controls the proxy, intercepted traffic, scope and (later) active
   scans, so taking it over turns Bosun into an attack tool pointed wherever the attacker likes.
3. **Recorded traffic.** Project files hold credentials, cookies and tokens for the systems being tested.
4. **Third parties.** Active tools must only send traffic to targets the user put in scope.
5. **The machine Bosun runs on.** No path from traffic or project files to code execution.

## Trust boundaries

```
 target sites (hostile) ──► proxy ──► recorder ──► project file (.bosun)
        ▲                     │                        │
        │                 scope gate ◄── tools/scanner  │
        │                     │                        ▼
 proxied browser (sees hostile pages) ───────►  UI/API  ◄── signed-in user (web UI, desktop, CLI, scripts)
                                                 ▲
                                    other hosts on the network (container mode)
```

- **Target content → everything.** Responses are parsed by the proxy, stored, and shown in the UI. They are
  never trusted, never rendered in the UI's origin, and never executed.
- **The proxied browser → the UI/API.** The same browser the user browses hostile sites with is often the one
  that shows the UI. A hostile page must not be able to talk to the API with the user's cookie.
- **The network → the proxy and UI.** By default both listen on loopback only.
- **Project files → the engine.** A `.bosun` file may come from someone else.

## Threats by STRIDE category

### Spoofing

- *A web page talks to the API as the user (CSRF, cross-site WebSocket hijacking).* Cookies are `SameSite=Strict`
  and `HttpOnly`; every state-changing request with a cookie must carry the per-session CSRF token in a header,
  which a cross-origin page cannot set without a CORS preflight the API never answers. The Origin header must
  match the UI's own origin exactly (scheme, host and port) or an allowlisted origin, on every request including
  the WebSocket upgrade; `Sec-Fetch-Site: cross-site` is refused. There is no CORS at all.
- *Non-interactive setup (containers).* `BOSUN_ADMIN_USER` with `BOSUN_ADMIN_PASSWORD_FILE` (and optionally
  `BOSUN_BOOTSTRAP_TOKEN_FILE`, whose content becomes a full-scope API token) create the first admin at start-up,
  only while there are no users, and each is audited (`setup`, `token.create`). Secrets come from files, never from
  environment values, so they stay out of `docker inspect` and process listings; the same holds for
  `password_file` on `proxy.auth` and the upstream proxy. Whoever can write those files or set that environment
  controls the first admin, which is the same trust as owning the container. `/healthz` is the only unauthenticated
  route besides `/status`: it returns `ok` and nothing else. The optional `/metrics` listener
  (`metrics_listen`, off by default) has no authentication and shows only counters; bind it to an internal interface.
- *DNS rebinding.* A hostile page rebinds its own name to 127.0.0.1 and becomes "same origin" with the UI. The
  Host header must be a known name (loopback names plus `api.hosts`); anything else gets 421.
- *Guessing passwords.* argon2id hashes, an 8-character minimum, the same work for unknown users as for wrong
  passwords. Attempts are counted *before* hashing. Each (address, username) pair gets three free tries, then
  waits 1 s, 2 s, 4 s and so on up to 60 s; one address gets 30 attempts per 15 minutes in total. Nobody is
  locked out by someone else's guesses, because the delay is per pair. At most `api.max_password_hashes` (default
  2) hashes run at once, and sign-in, `/setup` and password change share that cap. A distributed guesser (many
  addresses against one user) is slowed only by that cap, so use a long password and put the UI behind your
  own front door if it is exposed.
- *Stolen sessions and tokens.* Sessions end after `api.session_hours` idle (default 12) and at most
  `api.session_max_hours` after sign-in (default 168), however active; the idle expiry is only rewritten when it
  moves by over a minute. A password change ends the user's sessions and, by default, their API tokens, so a token
  made with a stolen password does not survive the reset. API tokens may expire (`expires_days`) and may be
  `read` scoped: such a token is refused (403) on anything but GET and HEAD. Users can list and end their own
  sessions; admins can list and end anyone's sessions and tokens and change roles (a role change ends the user's
  sessions; the last admin cannot be demoted).
- *A stolen or guessed password (TOTP second factor).* An account can turn on an RFC 6238 second factor (HMAC-SHA-1,
  6 digits, 30 s). Enrolment is two steps (a secret, then a first valid code), so a half-finished setup never locks
  anyone out. With it on, `POST /auth/login` only checks the password and returns a five-minute `pending` token
  bound to the client address; no session or cookie exists until `POST /auth/login/totp` receives the token and a
  code. A pending sign-in allows five code tries. Codes are compared in constant time against the previous, current
  and next step; the newest step used is stored in the account database and an equal or older step is refused, so
  a code works once (the update is atomic, so two simultaneous requests cannot both win). Wrong codes use the
  password limiter (three free tries per address and account, then growing delays; per-address caps) and also count
  towards ten failures per account across all addresses in 15 minutes, which locks the second factor of that
  account (and only that) for the rest of the window: guessing a six-digit code from many addresses is stopped at
  about ten tries per window. Ten recovery codes (80 bits each) are shown once, stored as SHA-256 hashes and work once; using one is audited.
  Turning the factor off, or making new recovery codes, needs a valid code or recovery code (so a stolen session
  cannot remove it). An admin can reset a user's factor (`DELETE /users/{id}/totp`, or `bosun user totp-reset`; the
  user's sessions end) for a lost device, and can require a second factor of every password account: until a
  session's account has one, the API answers 403 for everything except the enrolment pages. Limits worth knowing:
  single sign-on sessions are not asked for a code (the identity provider is the second factor) and are not subject
  to the requirement; API tokens made before the requirement keep working (they are not ambient credentials, and
  making one needs a session); the desktop login ticket skips the code, as it is a local single-use exchange.
- *Spoofed client addresses.* Behind a reverse proxy every client shares the proxy's address. Set
  `api.trusted_proxies` to the proxy's network; only then are `X-Forwarded-For` (the rightmost entry that is not a
  trusted proxy) and `X-Forwarded-Proto` believed, and used for limits, audit entries and the `Secure` cookie.
  From any other peer the headers are ignored.
- *The first-run setup.* No default account. The first admin is created with a random one-time code printed to
  the operator's terminal or container log; the browser link carries it in the URL fragment, which is never sent
  to the server or written to its logs.

- *Login tickets (the desktop app signing in).* An embedded engine (`bosun serve --embedded`) listens on loopback
  only and prints one single-use ticket on its stdout, which only the parent process reads. `POST /auth/ticket`
  exchanges it for an admin session: the ticket lives 60 seconds, is compared in constant time, is destroyed by
  the first attempt that matches (and by expiry), is refused from any non-loopback peer, and goes through the same
  per-address attempt limits as passwords. Both outcomes are audited. A page in the user's browser cannot use one: it
  never sees it, and the Origin and Host rules still apply to the request.
- *The desktop shell (a window and a child process).* The shell starts the engine as a child process, so the engine and
  the window are separate trust domains: a crash or hang in one does not take the other's memory with it, and the shell
  links no engine code. What it is trusted with: the ticket (read from the child's stdout pipe, which only it holds,
  and exchanged once over loopback; the shell refuses to send it to a non-loopback address) and the session cookie
  (held in the webview's cookie store, `HttpOnly`, `SameSite=Strict`; the UI's script never sees it). The ticket is
  not passed to the webview in a URL, script or event. The engine ends when its stdin closes, so a killed or crashed
  shell leaves no engine running; a hung shell does, until it is killed. The window has an empty capability set and no
  commands, and `on_navigation` allows only the engine's origin, as before. The engine binary is found next to the
  shell, so whoever can write that directory can run code as the user; installers put both in an admin-owned
  directory, and `BOSUN_BIN` is the user's own environment. One instance per data directory: the focus socket is on
  loopback and accepts only the word `focus`, which can do no more than raise the window. If the OS keychain cannot be
  used, the engine reports the error and exits (the shell then writes it to `desktop-error.txt`) rather than falling
  back to a plaintext key file on its own. The shell is not signed on any OS yet (see docs/releases.md, WP-22), so installers are verified with the
  cosign bundles and checksums on the release.

### Tampering

- *Traffic that reaches the UI through the proxy.* Requests the proxy would send to its own listeners are refused
  (the proxy knows the API's address), and the API refuses any connection whose source address belongs to one of
  the proxy's own outbound sockets (covers aliases such as other loopback addresses or the host's LAN address).
- *Compressed WebSocket messages from a target.* The proxy relays `permessage-deflate` frames untouched and inflates
  a copy only to record it. The copy is capped at the record limit (1 MiB per message), so a decompression bomb is
  cut and flagged truncated; corrupt data is stored as the raw compressed bytes, flagged. The extension header the
  server sends is read tolerantly, and the frame parser, inflater and header reader share the `ws_frames` fuzz target.
- *Repeater WebSocket recording.* The Repeater's own WebSocket recording uses the same inflater and 1 MiB cap as the
  proxy (and the same fuzz target); a test sends a 16 MiB deflate bomb through it.
- *Upstream SNI override.* `proxy.upstream_sni` (restart-only, a config-file setting) sends a chosen server name to a
  target instead of its own. It changes only the TLS name; the request still goes through `Gate::check` for the
  original host, and with `verify_upstream_tls` the certificate is checked against the name sent.
- *Alt-Svc stripping (WP-74).* `proxy.strip_alt_svc` (on by default, restart-only) removes `Alt-Svc` from every
  response the client receives, an edited response included, so a browser is not told about an HTTP/3 endpoint it
  could then use around the proxy where UDP is open (its traffic would not be recorded). The recorded response keeps
  the header, so History shows what the target said. Turning it off is the person's explicit choice.
- *Proxy upstream over HTTP/3 (WP-74).* `proxy.http3_hosts` (restart-only, exact host names) makes the proxy reach those
  `https` targets over QUIC (`h3up.rs`). TLS 1.3 only, ALPN `h3`, no 0-RTT, certificate checking only with
  `verify_upstream_tls`, SNI overrides and client certificates as for TCP, TLS secrets to the key log. Each resolved
  address is checked against our own listeners (`Connector::is_self_target`) and the UDP flow is registered with the
  loop guard. The proxy does not pin addresses for TCP either, so this adds no weaker path. UDP cannot cross an
  upstream HTTP or SOCKS5 proxy: the configuration refuses `http3_hosts` together with `upstream`, so traffic never
  quietly bypasses it. A request to a listed host is read whole (up to `max_request_body`, against the memory budget)
  instead of streamed, so a failed QUIC handshake can be repeated over TCP with the same bytes; a failure after the
  connection is up is reported (502) and not repeated, because the server may have seen the request. After a failed
  handshake the host stays on TCP for a minute. One connection per origin is kept (at most 64 origins, 30 s idle).
  Response bodies are streamed through a bounded queue, so QUIC flow control paces the target.
- *HTTP/3 client side (WP-74).* A reverse or transparent listener can also take QUIC on UDP at its own address
  (`http3` on the listener, or `proxy.http3` for the configured one; refused on any other listener, because browsers
  cannot send QUIC through an explicit proxy). It is new attack surface reachable by anyone who can send UDP to that
  port, so: the handshake terminates with a leaf from the Bosun CA for the SNI (the upstream's name for a reverse
  listener when none is sent; none, no connection, for a transparent one), TLS 1.3 only, no 0-RTT, no connection
  migration; a client address that has not been validated gets a QUIC retry before any state is kept (spoofed sources
  cannot make us hold connections); handshakes in flight are capped (1024), as are connections per client address (32),
  per listener (`max_connections`), and across the proxy (`max_connections`, shared with TCP); requests per connection
  are capped (100) and header sections limited (64 KiB); idle connections close at 30 s. `allow_clients` applies to the
  UDP source as to TCP. Requests go to the same handler as HTTP/1.1 and HTTP/2, so scope, rules, intercept, the memory
  budget and recording apply unchanged, and CONNECT is refused. The loop guard knows our own outbound UDP flows
  (`LoopGuard::is_own_udp`, matched by port because the socket is bound to a wildcard address), and the UDP address is
  one of our own listeners for the upstream clients' self-target check. Starting or stopping the UDP side is a
  listener change and is audited with the listener's other options. A transparent UDP listener assumes port 443 for
  the target (UDP has no original destination to ask the kernel for).
- *Legacy TLS (opt-in OpenSSL).* The `legacy-tls` build feature adds the system OpenSSL for targets that only speak
  SSLv3, TLS 1.0/1.1 or weak ciphers (`SendOptions::legacy_tls`, `proxy.legacy_tls_hosts`, restart-only). It is off in
  default builds and in the published images (CI fails if `openssl-sys` is in the default dependency tree), so the
  default attack surface is unchanged. When it is on it is used only by the raw engine's upstream connections, after
  `Gate::check` and to the pinned address: the module wraps a socket the engine already opened, so scope, the
  address checks and the memory budget apply as for rustls, and a pooled connection is never shared between stacks.
  What it weakens is the connection to the chosen target: the protocol and cipher are as bad as the server's, so
  anyone on the path can read or alter that traffic (this is the point of testing such a target, and the operator
  picks the host); certificate checking still follows `verify_tls`. It never serves the UI or the proxy listeners,
  and does not touch the proxy's browser-facing upstream client. OpenSSL is a C library: patches come from the
  operating system, so a `legacy-tls` build should be kept on a patched system. The `legacy-tls-vendored` variant
  links a private OpenSSL built from source with SSLv3, RC4, 3DES and the legacy provider: it reaches older servers,
  and the library is not patched by the operating system but only when `openssl-src` is updated and Bosun rebuilt,
  so it is never part of the published binaries or images, and a build that uses it needs that update routine.
  `deny.toml` allows `openssl-src` only as a dependency of `openssl-sys`, `bosun-http` and `bosun-testbed`. The
  Repeater's "Legacy TLS" checkbox (`legacy_tls` on the send) is per send, behind the same gate and scope checks.
- *Hostile HTML in the UI.* The UI's CSP forbids inline script and inline style and allows nothing but its own
  origin. Responses are shown as text; the "render" view is an iframe with an empty `sandbox` attribute (no
  scripts, opaque origin) whose `srcdoc` also inherits the UI's CSP. Syntax colour is drawn from a tokeniser's
  output as `<span>` elements, never as markup built from the body. The render frame is told the UI's colour scheme
  through one `<meta name="color-scheme">` that the UI writes (after the doctype, so the page's rendering mode
  does not change); the `sandbox` attribute and the CSP are untouched.
- *The message editor (CodeMirror 6).* CodeMirror writes its styles into a `<style>` element, which `style-src 'self'`
  blocks. In a shadow root it adopts a constructed stylesheet instead, which the policy does not govern, so the editor
  lives in one and the policy stays exactly as it was: no nonce, no `unsafe-inline`, and the e2e test checks the
  header. Target text is only the editor's document and span class names, never markup. Window shortcuts read the
  event's composed path, because inside a shadow root `event.target` is the host. Chromium's own editing can try to
  write an inline `style` attribute when typing replaces a selection; that is blocked (`style-src-attr`), and nothing
  depends on it.
- *Requests moved between tools.* Dragging requests, the palette, context menus and shortcuts all pass flow **ids**,
  never message bodies; a receiving tool fetches by id through the API, so the scope gate, role checks and audit
  still apply. A request sent to the Repeater travels through `sessionStorage` (as it already did) and is removed
  when read. Deleting from the History list is delayed by a five-second undo window, and the server is asked only
  when it passes; closing the page in that window leaves the requests stored.
- *Pop-out windows.* A pop-out is the same UI at `#/popout/<id>`, opened with `window.open` from the browser build. It is
  same-origin, so it uses the same session cookie, fetches its own CSRF token and opens its own event stream; it has no
  access the main window lacks. Windows talk over a same-origin `BroadcastChannel` and exchange only flow ids, panel
  names and window ids; every message is validated before use and anything else is dropped. Target content is never
  passed between windows. The desktop shell is unchanged: it exposes no IPC and may navigate only to the engine's
  origin, so it cannot open pop-outs (the UI reports that the window could not be opened).
- *Project files.* Opened with a bundled, current SQLite (`cargo deny` fails the build on SQLite advisories),
  with `trusted_schema` off, `cell_size_check` on and SQLite's defensive mode set. A file must carry exactly the
  schema this version creates: an extra trigger, view, table or index, or an altered column, is refused (a
  trigger would run the file author's SQL on our connection). Stored bodies are decompressed through a hard
  limit (128 MiB per body, 4 MiB per WebSocket message) and must match the size the file records, so a
  decompression bomb is refused as corruption. Importing someone else's project means copying rows into a new
  file, never working in the foreign file: `POST /projects/import` streams the upload (at most 2 GiB) into a private
  temporary file, opens it read-only with the checks above plus SQLite's quick check, and has SQLite write its live
  content into a fresh file (`VACUUM INTO`), so free pages, stale data and anything else hiding in the original do
  not come along. That file is then opened and upgraded like any other and only then given its name. A refused
  import leaves no file behind and writes an audit entry. A project name is 1 to 64 characters of letters, digits,
  spaces, dots, dashes and underscores (no path separators, no leading dot, no Windows device names), and names
  map to `<projects dir>/<name>.bosun`, so no request can name a file anywhere else. The import path has a fuzz
  target (`import_project`).
- *Switching projects.* Admin only, one operation at a time. The new project is opened and checked first, so a
  locked, damaged or hostile file changes nothing. Then the recorder, scope, rules and intercept settings change
  together (a request already in flight finishes into the project it began in), held intercept messages are
  dropped (nobody approved forwarding them in the new project), interception starts off, and every connected
  client gets `project_switched` with a new event epoch, so none of them keeps showing, or acting on, the old
  project's data. Settings saves wait for a switch in progress, so a setting is never saved to one project and applied
  to another. Exports and backups are consistent snapshots (`VACUUM INTO`) and are audited; they hold everything the
  project holds, credentials included, and are written owner-only.
- *A stale or replayed event position.* The stream names its epoch (a new one with each engine run and each project
  switch); a position from another epoch is answered with `reload`, never with events from the wrong project.
- *Two processes on one project.* `<project>.lock` is held exclusively while a project is open; a second open
  fails and names the process that holds it.

### Repudiation

- An append-only audit log (database triggers refuse UPDATE and DELETE) records sign-ins, account, token, scope,
  rule, kill-switch, role, session-revocation, login-ticket, second-factor (enrolment, enable, disable, recovery
  codes used or replaced, failed codes, the require-everyone policy, admin and CLI resets), project (create, open, close, rename, delete, export,
  backup, import and refused imports), proxy listener changes (`proxy.listener.add|update|remove`: address and
  options, never the password) and live proxy settings (`proxy.config.update`: the values that changed), and intercept changes (settings, response filter, drop, edited forward, forward-all),
  with the user and remote address. Admins can read it in the UI.

### Information disclosure

- *Map Local, Map Remote and throttle rules (WP-76).* Rules saved with `PUT /map-rules` (table `map_rules`, migration
  9) answer or redirect proxied requests next to match-and-replace. **Map Local** serves a file from a directory the
  user typed, so it is the one rule that reads this machine's disk on behalf of a client of the proxy: a list that holds a
  Map Local rule needs the admin role to save (testers may change the other kinds), and the change is audited
  (`maprules.update`, with counts per kind). The directory must exist when saved and is canonicalised; for each
  request the path is percent-decoded and refused when it holds `..`, a backslash, a NUL or any non-normal component,
  and the file's own canonical path (symlinks resolved) must still start with the directory's canonical path and be a
  regular file, otherwise the answer is 403 and nothing is read. A missing file falls through to the real target. Only GET
  and HEAD are answered from files, and a file larger than `proxy.max_buffered_response` is refused. Tests cover
  `..`, encoded `..`, encoded separators, NUL, backslash and symlinks that point out (unit tests in
  `bosun-proxy/src/mapping.rs`, and through a real proxy in `tests/mapping.rs`). Remaining gap: the file is opened by
  its canonical path after the check, so someone who can already write into that directory could swap a link between
  the check and the read; the directory is the user's own choice and is treated as trusted for writes.
- *Intruder wordlist files (WP-47).* With `api.wordlist_dir` set (off by default), the Intruder's `wordlist` payload
  source makes the server read a file from that operator-chosen directory on behalf of a tester, and
  `GET /intruder/wordlists` lists the files (both need the tester role). The client sends a relative path and gets
  the file's lines back as payloads in the attack, so it can read any text file below the directory and nothing else:
  the name must be a plain relative path (no `..`, backslash, NUL or absolute path), the file's canonical path
  (symlinks resolved) must stay inside the directory's canonical path and be a regular file, otherwise the answer is
  a 400 that does not say which check failed; listing does not follow symlinks. Lines over 4096 bytes are dropped, and
  a list of more than 200 000 lines is refused unless a `limit` is given, so a huge file is never held whole. The
  contents reach the attacker only as payloads of an attack they could have typed, and the attack is audited
  (`intruder.start`). Unit tests cover `..`, absolute paths, NUL, backslash and symlinks to a file and to a
  directory (`bosun-api/src/wordlists.rs`); API tests cover the refusals through the router. Remaining gap: as with
  Map Local, the file is opened by its canonical path after the check, so someone who can already write into the
  directory could swap a link in between; the directory is the operator's and is treated as trusted for writes.
  Do not point it at a directory that holds secrets.
- *Map Remote.* A rule sends matching requests to another origin (`http(s)://host[:port]`, nothing else). That is a
  new outbound target chosen by configuration, so it goes through `Gate::check` (as an automated source, which never
  leaves scope and never reaches private addresses unless a scope rule allows them): when the rule is saved (a 400
  naming the rule) and again for every request, because the scope can change afterwards. A refused request is
  answered 403 and recorded with the error; nothing is sent. The connection is then made by the proxy's normal
  upstream connector, which resolves the name again (the same resolve-then-connect gap the proxy's other traffic has,
  since proxy traffic is the user's own browsing and is not pinned). The history keeps the target the client asked for,
  and the Host header follows the new target.
- *Throttle rules* only delay: latency of at most 60 s a rule, and a bandwidth limit on response bodies. They hold a
  connection open longer, so they count against the same connection caps and budgets as a slow upstream.

- *Data-changing checks.* Checks that save data run only when named, or when a scan says the target is a test system
  (`test_system`, `--test-system`, the Scans panel's checkbox), which also sends POST forms. It needs the tester role,
  which could name those checks already, and the scan's audit entry says so. A schedule keeps the setting.
- *Certificates in the crawling browser.* As the spider and the scanner do, the browser crawl and a scan's browser
  checks accept any certificate unless asked to verify (`verify_tls`). Someone between Bosun and the target could then
  answer as it and read what the crawl sends, including a session given in its headers. The browser still resolves only
  the names the gate approved. The login recorder always verifies.
- *Client certificates (WP-33).* A project can hold a certificate and private key per host pattern
  (`/client-certs`, table `client_certs`), for targets that require mutual TLS. The key is sealed with the data key
  (purpose bound to the host) before it reaches the project file, so a copied or exported project does not carry a usable
  key without the data key; the chain is public. No endpoint returns key material: a list shows host, subject and
  expiry. Adding and removing need the admin role and are audited (`clientcert.add`, `clientcert.remove`). The key is
  decrypted only into the proxy's in-memory registry, which the proxy's upstream connector and the tools' engine
  share; a certificate is presented only to hosts that match its pattern (exact, or `*.` suffix), never to a host
  chosen by target content. A PEM or PKCS#12 upload is untrusted input: 64 KiB cap, parsing off the async workers,
  a key that does not match its certificate refused, fuzzed (`client_cert`). Anything running as the same OS user can
  still read the data key (see above), and a target that asks for a certificate learns the subject of ours.
- *Authorisation matrix (WP-56).* `POST /auth-matrix` is tester-only and audited. Account headers may name vault
  entries, which are opened server-side and used only as request headers to hosts the scope gate allows; they are not
  returned, logged or written to the audit entry (it holds counts only). A secret with a line break is refused, so a
  vault value cannot inject headers. The replayed requests are recorded as flows like any Repeater send. With `save_issues` the findings become issues that
  point at the probe's recorded flow; they hold labels and account names, no credentials.
- *Access checks in a scan (WP-97).* A scan given `access` replays requests its own login made: with no credentials,
  and as a second account. Only `GET` and `HEAD` are replayed (`POST`, `PUT` and `PATCH` only on a test system,
  `DELETE` never), links that look like sign-out are left alone, and every request goes through the gate and is stored
  as a flow. An address that carries a session (`?sid=`, `;jsessionid=`) is not replayed, so one account's session is
  not sent as another's. The replays run before the attacks, within the scan's request limit and rate. Every header the scan or the second account was given is stripped from the request before the other
  identity's are put on, so one account's token is not sent as another's. The second account's headers and login are
  part of the queued request, sealed with the data key like the scan's own headers, and are in no log or audit entry
  (the audit entry says how many identities). `access` is refused on a schedule. What is replayed is worked out by the
  server; a list sent by a client is discarded.
- *Advisory feeds (WP-82).* A feed changes what the scanner reports, so it is accepted only with a valid Ed25519
  signature from a key the admin trusts; the keys and the feed are admin-only and audited (a refused feed is audited
  too). The stored feed is verified again every time it is loaded, so editing the project file or changing the
  trusted keys cannot make an unsigned feed count (the scanner falls back to the built-in advisories). `sequence`
  must rise, so an old signed feed (one that lacks a later advisory) cannot be put back. The content is checked before
  use: sizes, lowercase product names, known severities, numeric versions and `http(s)` links only (a reference is shown
  as text, never as a script URL). Nothing is fetched: there is no automatic update and no lookup to a third party. A
  feed signer is trusted to publish honest advisories; a bad one could hide a vulnerability, which is why the keys are
  an explicit, audited choice. Versions come from banners, which the target controls: a target can claim any version, so
  the findings are Tentative. A banner can also name a distribution (`(Ubuntu)`, `4ubuntu2.19`): a feed's optional
  `backports` entries (known distribution, plain package version, checked like the rest of the feed) let a package at or
  past the distribution's fix be skipped, so a target that claims a patched revision is believed only for that
  finding; without a fix to compare, the finding is lowered one severity and says to check the distribution's tracker.
  The fingerprint code reads untrusted response headers and bodies with bounded patterns and has a fuzz target
  (`components`). The Technology panel only shows the scanner's wording and the target's text as text; loading a feed
  or a trusted key from it uses the same admin-only, audited endpoints. The release feed is signed with the project's
  Ed25519 key (a repository secret, never in the image) and also cosign-signed keyless like every release file.
- *Content and parameter discovery (WP-81).* Wordlist runs can send thousands of requests, so every one goes through
  `Gate::check` (scope, kill switch, per-host rate limit), the run is capped (`max_requests`, 200000 at most; words
  at most 100000; two runs at once), and a refused request ends the run instead of being asked again for every word.
  Words cannot hold spaces, line breaks, `#`, `?`, `&` or `=`, so a word cannot change the request line (a line of a
  file or vault list that does would be skipped, not sent). Parameter batches are the same requests with several
  names in one query or body, still one gate check each. Only hits are recorded as flows. Starting and stopping are
  audited.
  A wordlist file is the one place this tool makes the server read its disk: it is held to the Intruder's rules (below
  `api.wordlist_dir`, plain relative path, symlinks resolved and kept inside, regular file, bounded line length and
  count). A vault wordlist is opened on the server and its words go to the target as paths or parameter names, so a
  vault entry chosen as a list is sent to the target by design; the audit entry names the entry's id and nothing of its
  content. A signed-in run uses the session handling of WP-56 (see below): the login goes through the gate, is not
  recorded as a flow, and the session cookie or token is sent with every word, so a wordlist run signed in is
  authenticated traffic to that host under the usual scope and rate limit. A failed sign-in ends the run, so a wrong
  password is not tried for every word.
- *Signed-in scans and crawls (WP-56).* A `session` on a scan or crawl names a login request whose body and headers may
  hold `{{vault:ID}}` placeholders. The secrets are opened on the server and appear only in the login request, which
  goes through the scope gate like every request. The login exchange is not recorded as a flow, so the password is not
  written to the history; the requests that follow carry the session cookie or token and are recorded like any request,
  so the history holds a session credential (project data, as sensitive as the target's own traffic). A secret with a
  line break or NUL is refused. The audit entry says a login macro was used and nothing else. A failed sign-in is never
  repeated (account lockout), and a run signs in at most 25 times. An optional refresh call is a second request of the
  same kind (same gate, vault placeholders, not recorded as a flow); it carries the session's own cookies or token, not
  the credentials, a failed refresh falls back to the one sign-in, and a run refreshes at most 25 times. An optional
  `prefetch` request reads a one-time token (a CSRF token) from the login page before each sign-in: it is a request of
  the same kind (gate, not recorded as a flow, counted in the same 25 sign-ins), and the token it reads is text from
  the target. It is put into the login request only where the macro says `{{token}}`, `{{token|url}}` or
  `{{token|json}}`; a token that is empty, longer than 4 KiB or holds a line break or NUL ends the sign-in with an
  error, so a hostile login page cannot add a header. The cookies the page sets go with the login request in place of
  its own `Cookie` and `Authorization` headers, and nothing from the page is ever rendered or audited.
- *Recorded browser logins (WP-56).* `POST /login-recordings` is tester-only and audited by login URL (without its
  query) and vault entry id, never by value. The server opens the password (and a vault username) and types it into
  a page in Bosun's own browser (the crawler's launch: clean environment, own profile, sandbox, only gate-approved
  addresses resolvable); every request the browser makes, the login page included, goes through `Gate::check` as source
  `crawler`. The password is in the page and in the server's memory for the call, in no log and in no `Debug` output
  (`LoginFill`, `Secret` and `RecordedRequest` print nothing of it). What comes back and what is saved holds
  `{{vault:ID}}` placeholders only: the plain, percent-encoded, JSON-escaped and form (`+`) forms are replaced in the URL,
  headers and body in one pass; `Cookie`, `Authorization` and `Referer` are dropped; and a recording in which the
  password (or its base64) is still present after that is refused whole, so a form that hides it from the replacer fails
  closed. Passwords shorter than 4 characters are refused (they would match unrelated text). The recorded requests are
  not stored as flows, so they are not in the history. The login page is untrusted: it is loaded in the browser, never in
  the UI's origin, and a page script that sees the typed password can send it to wherever the gate lets the page reach,
  so record only against pages in scope that you would type that password into. Response bodies are used on the server
  to suggest a capture rule and are not returned. Saved macros (`PUT /login-macros/{name}`, tester, audited) are project
  settings in the shape of a scan's `session`, checked the same way, and hold placeholders only.
- *Credential vault (WP-68).* Named secrets (auth configs, passwords, tokens, later OAST keys) in the project table
  `vault`. Each secret is sealed with the data key, with a purpose bound to its row id, before it reaches the project
  file, so a copied or exported project holds ciphertext only. No endpoint returns a secret: lists and results carry
  id, name, kind, timestamps and a hint (the last two characters of a secret of 12 or more, otherwise a fixed mask).
  Features refer to an entry by id and open it server-side (`vault::open_secret`). Writes need the admin role and are
  audited by name, never by value; secrets are limited to 64 KiB and 500 entries. A secret is plain text in the
  request that creates or replaces it (use TLS off loopback), and anything running as the same OS user can still read
  the data key. The PKCS#12 password of a client certificate is not stored (it is used once to unpack the file), so
  there is nothing of WP-33 to move into the vault.
- *Encrypted projects (WP-29).* A project can be encrypted with a passphrase (`/encryption/enable`, admin, audited).
  A random 64-byte project key (32 bytes to seal, 32 to key the body hashes) is generated and stored only wrapped:
  XChaCha20-Poly1305 under a key from Argon2id (64 MiB, 3 passes, 16-byte random salt; the cost is stored with the
  wrapped key and bound into its associated data, and a cost outside 8 KiB to 512 MiB, 1 to 12 passes and 1 to 8 lanes
  is refused before it is run, so a hostile file cannot hang the engine). The data key and the OS keychain are not
  involved: the project is self-contained, so a copied, exported or backed-up file opens with the passphrase and not
  without it, on any install. *What is sealed:* every body (compressed, then sealed as one record), every header block
  (which hold `Cookie`, `Authorization` and `Set-Cookie`) and every WebSocket payload. Each record's associated data
  names what and where it is (the body's keyed hash, or the flow and slot, or the message's flow, time, opcode and
  direction), so a record moved to another place fails to open, as does any changed byte; both are errors, never
  garbled content. *Sealed fields:* the text columns that can carry captured secrets are sealed one value at a time
  in the same format, bound to their table, column and row (`field:<table.column>:<row>`), so a value copied to
  another cell fails to open. They are: a flow's query string and fragment (moved into `flows.path_q`, so `flows.path`
  holds the path only), note and error; an issue's path, detail and evidence (bound to its fingerprint); an Intruder
  attack's request and configuration and each result's payloads, matches and extracts; Organizer notes; the findings
  of scheduled scans; an OAST callback's remote address and summary; Map Local/Remote rule specs; and the settings
  `repeater_tabs` (raw requests with cookies), `saved_filters` and `proto_schema`. A plain text value where a sealed
  one belongs, in an unlocked encrypted project, is refused as untrusted, and so is a sealed value in a plain
  project. An issue whose flow was deleted has its evidence set to a plain `[]`, which says nothing and is read as
  it is. A project encrypted before the fields were sealed has them sealed the first time it is unlocked (a mark on
  the `encryption` row records it). Bodies are named by an HMAC-SHA-256 of their content under the project key, not a bare hash, so a
  known file's hash cannot be used to find it in a project (identical bodies are still stored once). The search index
  is dropped and not kept (it was the text of every body and header block), so body search finds nothing in an
  encrypted project; the search on host and path (without its query string) still works. For the same reason
  the history terms `note:` and the issue text filter on detail and path find nothing in an encrypted project, and a
  `path:` term matches the path without its query string. Turning it on converts everything in one
  transaction, then checkpoints the log and runs `VACUUM`, so the old pages are not left in the file (`secure_delete`
  also zeroes freed pages; a flash drive may still keep old copies of blocks, which only disk encryption covers).
  *What is not sealed, and is still readable in a copy (known leaks):* the host, port and scheme of every flow, issue,
  attack and probe (indexes, filters and the site map need them, so a copy shows which sites were tested and when);
  the method, path without its query string, `base_path`, status, sizes of requests, responses and bodies, times,
  MIME type, tags and scope flag of every flow; counters, states, titles, rules, severities and fingerprints of
  issues; attack and schedule names, kinds and timings; the Intruder results' own error text and statuses; OAST
  probe tags and labels and callback names (a DNS name with the tag); the scope, match-and-replace, intercept and
  response-filter settings (read before the project can be unlocked), tracker and notification destinations, the
  OAST backend settings and the advisory feed and trust keys; custom check YAML. A path segment that carries a token
  (`/reset/<token>`) is therefore visible; only the query string and fragment are sealed. The credential vault is sealed with the install's data key as before (not with the project key), so a copy of the file
  carries those secrets as ciphertext that is only useful with that install's data key. *Locked and unlocked:* a
  project that is opened from disk, imported or copied starts locked. Locked, every API route that reads or writes
  content answers 423 (a gate in front of the router; sign-in, project management and the encryption routes stay
  open), reading a body, header or payload and recording new traffic fail with a "locked" error, and the key is not
  in memory. The proxy keeps forwarding but cannot record, so unlock before capturing; the recorder reports what it
  loses as for any failed write. Unlocking and the other changes are admin-only, take the passphrase in a request
  body (use TLS off loopback), and a wrong passphrase waits one second before it is answered and is audited as
  `project.unlock_failed`; nothing audited, logged or returned holds a passphrase or a key. *Changing the passphrase*
  wraps the same key again under a new salt (no body is touched); it needs the old passphrase and works while locked.
  *Rotating the key* (for a key that may have leaked) generates a new project key and re-seals every record under it,
  renaming the bodies, in one transaction; an old copy of the file still opens with the old key and passphrase, so a
  leaked copy stays readable. Limits: the key is in the engine's memory while unlocked (anything running as the same
  OS user, or a memory dump, can read it; it is zeroed on drop but swap and core files are not controlled); a
  passphrase is only as strong as it is chosen (8 characters minimum, and Argon2id makes guessing a stolen file slow,
  not impossible); and a file whose `encryption` row is deleted looks like a plain project and would record new
  traffic in the clear, though it cannot open the old sealed records. *Turning encryption off* (`/encryption/decrypt`,
  `bosun project decrypt NAME` with the passphrase on stdin) needs the passphrase (it works on a locked project, and a
  wrong one is audited as `project.decrypt_failed` after the same one-second wait), re-seals every record to plain
  text in one transaction, rebuilds the search index, deletes the wrapped key and compacts the file; it is admin-only
  and audited as `project.decrypt`. The unlocked window is the same as for any unlocked project, and afterwards a copy
  of the file holds everything in the clear. While the project is locked its Map rules are not loaded (they are
  sealed), so the proxy applies none until it is unlocked; an OAST callback that arrives while it is locked cannot be
  stored. Fields other features seal themselves (the vault, queued and scheduled scan requests) stay sealed
  with the data key, not the project key.
- *The CA key at rest.* Sealed with ChaCha20-Poly1305 under a 32-byte data key that lives apart from it:
  `BOSUN_DATA_KEY`, a mounted secret file, or `data.key` (0600). Files and directories are created 0600/0700, and
  the key file's permissions are checked on load.
  The desktop apps keep the data key in the OS keychain for new installs (`data_key_store = "keychain"`;
  Credential Manager, macOS Keychain, Secret Service), so copying the data directory alone no longer yields it.
  An existing `data.key` stays until `bosun key migrate --to keychain` moves it (the CA key is opened with the
  moved key before the file is overwritten and removed). A missing keychain entry, or a missing key file next to a
  sealed CA, is an error, never a silently generated new key, so the sealed CA is not orphaned. Anything running as the same OS user can still ask the
  keychain for the key; `doctor` reports where it lives. The real keychain is not exercised in CI (tests use an
  in-memory store).
- *The UI's certificate.* The interception CA never issues the UI's certificate, so nobody is pushed to trust it in
  an everyday browser. With `api.tls` the UI serves `api.tls_cert`/`api.tls_key` (re-read on change or SIGHUP) or a
  self-signed certificate of its own: not a CA, key sealed like the CA's. A reverse proxy is the recommended setup
  (`docs/ui-tls.md`); `doctor` warns about a network-facing UI without TLS.
- *File permissions on Windows.* On Linux and macOS data files are 0600 and directories 0700, and the key file's mode
  is checked on load. Windows has no such modes; Bosun relies on the data directory being inside the user's profile
  (`%LOCALAPPDATA%`), which other standard users cannot read, and does not rewrite ACLs. Keep the data directory
  there (or somewhere only you can read) and use disk encryption.
- *`bosun run` (WP-89).* The command gets the proxy address and the CA's public certificate (written to
  `<data>/run/bosun-ca.pem`) through its own environment. Nothing is added to the system trust store or the system
  proxy, so the CA can impersonate sites only to that process and what it starts. Its requests are ordinary proxy
  requests: scope, the stop switch and the audit rules apply. A record-only engine started for the run listens on
  loopback only and exits when the command does. The key never leaves the data directory. A shell history entry or
  process list shows the command line, as for any command. Inherited `NO_PROXY` is replaced, so the run cannot be
  quietly bypassed by the environment.
- *Portable mode (WP-88).* `--portable`, or a `bosun.portable` file beside the program, puts the data directory in
  `bosun-data` beside the executable. Nothing then goes to the user's profile or the OS keychain (the data key is a
  file in that folder, and saved logins are in `<data>/client`; `data_key_store = keychain` is refused). The cost:
  the folder is as private as the folder the program sits in. Unix modes (0700/0600) are still set on it, but on
  Windows it inherits the program folder's ACL, so a program kept on a shared drive, a USB stick or in a folder other
  users can read exposes the data key, the CA key's sealed file and the projects. Keep a portable copy somewhere only
  you can read, or on an encrypted volume. An explicit `--data-dir` always wins over the marker file.
- *The CA's reach.* One CA per install, never shared. The launched browser trusts it by SPKI pin
  (`--ignore-certificate-errors-spki-list`) in its own profile, so it never needs installing system-wide.
  `doctor` warns if it finds the CA in a system bundle.
  *Lifetime and rotation.* The CA lasts three years. `doctor` and the Settings page warn 30 days before expiry
  (`doctor` fails once it has expired). `bosun ca rotate` makes a new CA and keeps only the old certificate (in
  `ca/previous/`), deleting the old key so a retired key cannot be stolen later; it is a local command on the
  data directory and needs a restart. Rotate after the data key or the data directory may have leaked, and
  replace the CA wherever it was installed by hand. `--permit-domain` makes the new CA name-constrained (DNS
  names under the listed domains only, all IP addresses excluded), which limits what a stolen key can
  impersonate on test devices to the scope's own domains; it relies on the client enforcing the constraint
  (current browsers and OSes do, some embedded TLS stacks do not).
- *The DOM XSS scan.* `active-dom-xss` loads target pages, with payloads in the URL, in the crawler's browser, so
  the page's scripts run there. That browser holds one thing of value, the scan's own login: the scan's headers and the
  session login's cookie and `Authorization` are set on each page, so the target's scripts act as that user, and a header that is not a cookie goes with every request the page makes to any host in scope.
  Otherwise it holds nothing (own profile, clean environment, sandbox, only gate-approved addresses resolvable,
  WebSockets blocked), every request it makes goes through the gate as source `scanner`, and a payload only sets a
  global. The injected script also sends the page a `message` event and stands in for its referrer; both stay inside
  the loaded page. The instrumentation record is written by the page, so it is capped and
  parsed as untrusted (fuzzed), and a page cannot claim a payload ran without knowing the canary. The check is opt-in.
- *The client-side desync scan.* `active-client-side-desync` makes the browser send a `POST` whose body is a
  second, cut-off request, to a server that may read it as one. The page is blank (no origin of the target's), the
  script reads no response, and every request goes through the gate as source `scanner`: five per origin. The
  connection is the browser's own, in a profile used for nothing else, so no other user's request can be hit (that
  is the difference from the server-side smuggling checks). The browser for this check runs with Chromium's Local
  Network Access check off so internal targets can be probed; the gate and the pinned names still decide what can
  be reached. It is given the scan's headers too, but its requests are cross-site fetches, which leave out a cookie
  without `SameSite=None`, as a real victim's browser would. Opt-in.
- *YAML checks with requests.* A stored check's `requests:` section runs only when a scan names it: opt-in, by `active-custom-yaml` (all
  enabled ones) or by the check's own id. With nothing named it stays quiet. The check is text a user (or an import) wrote, so it is bounded and cannot choose a host:
  the connection and `Host` header come from the scan target, a path must start with `{{BaseURL}}`, `{{RootURL}}`
  or `/`, and text that does not leave a path (`{{RootURL}}@other.test/`) sends nothing. Every request goes through
  `Gate::check` as source `scanner` and is recorded as a flow, counts against `max_requests` and the memory
  budget (`max_body`), and obeys pause and stop. Matching reads the response only, with the check language's
  linear-time regexes and no code. Methods and bodies are the check's own, so a check can write data to a target:
  that is why storing one needs the tester role (and is audited as `check.add`). A check that waits for an
  out-of-band callback (`{{interactsh-url}}`) runs only in a scan with an OAST session, and a callback proves only the
  request that carried its tag.
- *Secrets in child processes.* The launched browser (and any later child: crawler browsers, plugins) starts from an
  empty environment plus an allowlist (`PATH`, `HOME`, display and `XDG_*` variables and similar), so
  `BOSUN_DATA_KEY` never reaches a process that loads hostile pages. Every spawn goes through
  `child::clean_command`.
- *Secrets in responses.* API responses are `Cache-Control: no-store`; tokens are stored only as SHA-256 hashes
  and shown once; password hashes never leave the account database. TOTP secrets are sealed with the data key
  (ChaCha20-Poly1305, bound to the user id) before they reach the account database, and shown once at enrolment;
  recovery codes are stored only as hashes. Someone who holds both the account database and the data key can read
  the secrets, as with the CA key.
- *Reports (`bosun-report`).* A report carries target content (URLs, evidence excerpts), so each format escapes it
  for its own syntax, and secrets (URL credentials, `Authorization`, cookies, bearer tokens, JWTs, `password=`-style
  pairs) are redacted unless the caller opts out. The HTML report has no script, no links and no external loads,
  and a CSP of `default-src 'none'` plus the hash of its own stylesheet, in a `<meta>` and as the header to serve it
  under (`html_csp`); it is never rendered in the UI's origin. Redaction is pattern-based and best effort: a secret
  with an unusual name can survive, so treat a report as sensitive. `GET /issues/report` needs the viewer role; keeping secrets (`redact=0`) needs the tester role and is audited
  (`issues.report`). The response is always an attachment, `nosniff`, with `sandbox` plus the report's own CSP (the
  API's CSP layer keeps a handler's stricter policy), and the UI saves it as a file instead of showing it. A
  Playwright test opens a saved report and checks that no script exists and nothing is requested. `bosun report
  --input` renders a file offline.
- *Issue tracker export and push (WP-85).* `GET /issues/{id}/tracker` prepares one issue (title, Markdown body, the
  create-issue JSON for GitHub, Jira or Linear) for the user to copy or post by hand; it makes no request. Because the
  text leaves Bosun, it needs the tester role, redacts secrets by default (the same redaction as reports; `redact=0`
  keeps them) and every export is audited (`issues.tracker_export`). Content goes into JSON string fields and
  Markdown that is escaped and fenced, never rendered in the UI's origin.
  `POST /issues/{id}/push` sends that text to the tracker. Rules: the settings (`PUT /trackers`) are admin only and
  audited (`trackers.update`, names of hosts and trackers, never a credential); the credential is a vault entry
  referred to by id, opened server-side for the one request, never returned, logged or audited; every destination
  must be on the user's allowed-hosts list when saved, and the request itself goes through `Gate::check` on a gate
  restricted to that list (`Gate::restricted_to`: the target's scope does not apply to it and the Repeater's
  out-of-scope policy never lifts the list; the kill switch, per-host rate limit and the refusal of
  loopback, link-local, host-network and internal addresses, including a name that resolves to one, still apply
  unless the rule sets `allow_private`; a rule without a scheme means https; a rule that names a literal address
  allows it, as in the scope). The connection goes to the pinned address with TLS verified against the public roots. Pushing needs the tester role
  (the text leaves Bosun), redacts secrets by default, and is audited whatever the outcome (`issues.tracker_push`).
  The tracker's answer is untrusted: it is capped at 256 KiB, parsed as JSON only, and only a key and an http(s) link
  are used; error text is cut to 200 characters without control characters (fuzz target `tracker_answer`). The
  response is not followed or rendered, and no redirect is followed. Residual risks: an admin can allow a plain-http
  or private host, which sends the credential in the clear or to an internal service (their explicit choice, visible
  in the settings and the audit entry); redaction is best effort, so an issue pushed with `redact` off, or with an
  unusual secret, can leak into the tracker. The created key and link are kept per issue and tracker, so a second
  push sends nothing and returns them (`already`; audited as `issues.tracker_push`); `GET /issues/{id}/links` shows
  them to a viewer (a key and an http(s) link already validated, never a credential), and the UI opens a link with
  `rel="noopener noreferrer"`. The link check, the send and the storing of the link run under one lock, so two pushes
  of an issue at once cannot both reach the tracker: the second waits and returns the first's link (a slow tracker
  delays other pushes, at most 30 seconds each; a crash between the send and the stored link can still allow one
  duplicate). A failed push keeps nothing, so a retry is allowed.
  Authentication: a tracker's `auth` is `token` (its own scheme) or `bearer` (`Authorization: Bearer`, for a Jira
  Server or Data Center personal access token or an OAuth access token). With `oauth` set, a 401 makes Bosun
  exchange the refresh token for a new access token at the configured token endpoint, once per push, and retry. The
  token endpoint must be on the same allowed-hosts list (checked when saved) and its request goes through the same
  restricted gate; the client secret and refresh token are vault entries opened server-side and sent only in that
  request body (form-encoded, or JSON for endpoints such as Atlassian's that want it; the setting is `token_format`). The answer is capped at 256 KiB and only `access_token` and `refresh_token` are read; a refused refresh
  reports the status and the `error` code only (restricted to a plain character set), never the body. New secrets
  are written back to the vault (the access token, and a rotated refresh token), and each refresh is audited
  (`trackers.oauth_refresh`, vault entry ids only). The refresh runs under the push lock so a rotating refresh token
  is not spent twice. Residual risks: the token endpoint is trusted with the client secret and refresh token (an
  admin who allows a plain-http or private endpoint sends them in the clear or to an internal service); a refresh
  that succeeds but whose write to the vault fails loses a rotated refresh token (the error says so, the
  administrator re-enters it); refresh is triggered by 401 only. The settings form and `bosun issue push` use the same routes and
  roles as the API; no credential is typed into the form (a vault id is picked).
- *Optional AI assistance (WP-86: "explain this response", "suggest test ideas", check drafting; a monthly token cap
  beside the call cap).* Test ideas (`POST /ai/ideas/preview`, `/ai/ideas`, `bosun ai ideas`) follow every rule below:
  the preview shows the redacted request and response, the byte cap, redaction and the never-send list apply, and the
  call is counted and audited (`ai.ideas`). Its answer is untrusted text like any other: cut, stripped of control
  characters, shown in a `<pre>`, never rendered as HTML and never run; it may describe a request, but nothing makes one
  (the model has no tools and the engine has no path from the answer to the network); a tester who wants to try an idea
  sends it from the Repeater, through the scope gate. The token cap (`monthly_token_cap`, default 1,000,000, at least
  1,000) counts the endpoint's reported usage, else four bytes a token; an estimate of the input is reserved under the
  same lock as the call count, so a call that would pass the cap is refused (429) before anything is sent, and the
  answer's tokens are added after. The CLI (`bosun ai ideas|draft`) prints the same preview and sends only with
  `--send`. The first slice: Off by default: with no endpoint saved,
  `POST /ai/preview` and `/ai/explain` answer 409 and the engine makes no connection (tested with a listening mock).
  Settings (`PUT /ai`) are admin only and audited (`ai.update`: endpoint host and port, API kind, model, caps; never a
  key). The endpoint is any OpenAI-compatible or Anthropic API, local or remote; the key is a vault entry opened on the
  server for the one request and never returned, logged or audited. A **remote endpoint is a disclosure of target data
  to a third party**; the settings page says so and the preview names the endpoint and whether it is local. What leaves
  is only the text the tester was shown by the preview and then approved by pressing Send: the request line, response
  headers and the start of the body, run through `bosun_report::redact` (cookies, `Authorization`, tokens, JWTs,
  `password=` style pairs), cut to the byte cap (default 32 KiB, at most 256 KiB), with a fixed instruction that is
  shown too. The server redacts and checks the cap again on what it is given, so a hand-edited or direct API call
  cannot send more than the cap or an unredacted secret it can recognise; the preview text uses LF line ends so the
  text box and the wire agree (tested byte for byte). Binary and undecodable bodies are not sent. Redaction is pattern
  based: an unusual secret in a body can still go; the preview exists so the tester can trim it. Every attempt that
  passes the cap check is audited as `ai.explain` with the flow id, host, byte count and a SHA-256 of the text, never
  the text. A per-project cap on calls per calendar month (UTC, default 50) is counted under a lock before the send, so
  concurrent calls cannot overrun it; at the cap the server answers 429 and sends nothing (an attempt that fails after
  it was counted still counts). The request goes through `Gate::restricted_to` the endpoint's own host: the kill switch
  and per-host rate limit apply, and a name that resolves to loopback or a private address is refused unless the admin
  marked the endpoint local; plain `http` is accepted only for a local endpoint. The model's answer is untrusted: the
  response is capped at 256 KiB, parsed as JSON only, the text is cut to 16,000 characters with control characters
  removed, and the UI shows it in a `<pre>` as text (no `{@html}`, no Markdown, links inert). It is never executed, no
  tool or request it proposes is run (the model has no tools; a prompt injection in a target's page can mislead the
  reader but cannot act), and nothing is saved from it. Tester role is needed to preview or send (a viewer can see only
  the settings and the count). Not yet built: test ideas and the CLI.
  *Never send to a model.* The AI settings carry a list of host rules (`never_send`, admin only; each change is audited
  as `ai.never_send` with the list before and after). Every AI call checks it on the server, before any content is read
  into a prompt: a flow or finding on a listed host is refused with 403 and an audit entry (host only, no content), and
  the refusal is not counted as a call. As the last line of defence, the text about to be sent (which a tester may have
  typed or edited, and which then has no flow to check) is refused when it names a listed host, as a literal or as the
  suffix of a `*.` rule. This is a substring match, so a host written in an unusual way (an IP literal for a name, an
  encoded form) can slip past the text check; the flow and finding checks are exact. *Check drafting.* `/ai/draft/preview`
  and `/ai/draft` build the prompt from a finding, the redacted response of its flow and the tester's description, with
  the same redaction, byte cap, call cap, gate, audit (`ai.draft`) and never-send refusals as explain. The reply is
  untrusted text: control characters are removed and a Markdown fence is stripped, then it is run through the check
  loader (size and regex limits, no code, no network) and returned with `valid` and the error. It is never stored and
  never run by the engine; the user reads it in an editable box and saves it with a separate press of the ordinary
  `POST /checks` (tester, validated again, audited `check.add`), so an injected prompt in a target's page can at worst
  produce a misleading draft that a person then has to accept. *Timeout.* `timeout_secs` (1 to 900, default 30) limits the
  whole call, including the wait for the first byte; it only applies to the model call.
- *An open proxy.* The proxy refuses to start on a non-loopback address without proxy authentication or a
  client allowlist. The same check applies to every listener added while running (`POST /proxy/listeners`), so an
  admin cannot open one by mistake; each listener has its own credentials and allowlist, and a listener's
  credentials are never returned by the API or written to the audit log. Added listeners (with their passwords) are
  kept in the account database, the passwords sealed with the data key, so they come back after a restart.

### Denial of service

- Bodies the proxy buffers are capped (request 64 MiB, buffered response 64 MiB; larger responses stream through
  and are recorded truncated). Decompression for display stops at 32 MiB (no zip bombs). WebSocket frames are
  parsed incrementally and recorded up to 1 MiB each. Header counts are capped. The certificate cache is an
  LRU. Upstream connections time out.
- *Memory exhaustion.* One byte budget (`proxy.memory_budget_mib`; default half the container's cgroup limit, else
  1 GiB) covers request bodies as they are read, buffered responses, captured response bodies and history waiting
  to be written. Past it, requests get 503 and recorded bodies are dropped. The recorder queue is bounded and
  never blocks the proxy: when it is full or memory is short, a flow is recorded as headers only and marked
  truncated (counters in `/proxy` under `stats`). A write that fails is retried once; after that the batch is
  counted as lost and a `recorder_failed` event tells the UI. The intercept queue is capped by item and byte count
  (`max_intercept_items`, `max_intercept_bytes`): a message that does not fit is refused with 503 and is *not*
  forwarded, and the UI shows it. An optional timeout forwards a held message unedited. When a request body is
  refused (413 or 503) the proxy first reads and discards the rest of it, at most 8 MiB and 5 seconds, storing and
  reserving nothing, so the client can finish its upload and read the answer instead of getting a reset. That costs a
  refused request bounded bandwidth and time on a connection that the connection limits already cap.
- *Slow and many connections.* Both listeners set a header-read timeout (`header_timeout_secs`, default 30; it
  also bounds idle keep-alive connections), HTTP/2 limits (100 concurrent streams, 64 KiB header list, keep-alive
  pings) and a cap on concurrent connections (`proxy.max_connections` 1024, `api.max_connections` 256). Past the
  cap, new connections are closed at once and existing ones keep working. Keep the caps well under half the
  process's open-file limit: a proxied connection also holds an upstream socket. Refused proxy connections are
  counted (`connections_refused` in `/proxy` stats): they never become flows, so a load test that opens more than
  the cap will see fewer flows in History than requests sent. Each proxy listener may also set `max_connections`
  (changed live, audited with the other listener options): past it that listener closes new connections, so one
  exposed listener cannot use up the shared cap; refusals there are not counted in `connections_refused`.
- *History queries.* The query language (`docs/query-language.md`) is parsed in Rust and compiled to an SQL
  condition that uses bound parameters only: no query text is ever part of the statement. Length, term count and
  nesting are capped, a query that runs over five seconds is interrupted, and the result size is capped like any
  listing. The parser has a fuzz target that also runs what it produces against a real project (it found that a NUL
  character cut a bound full-text phrase short).
- *Copies and exports.* A recorded request carries other people's secrets (session cookies, bearer tokens). "Copy as
  cURL, PowerShell, Python, JavaScript or Go" and the HAR export replace the values of `Authorization`, `Cookie`,
  `Set-Cookie`, API-key and CSRF headers with `REDACTED` (cookie names stay) unless the person ticks "Keep cookies and
  authorization values", a preference of that browser that starts off. Values go into shell and code text only through
  quoting that the tests check against a real shell, and the HAR file is built in the browser from the same API calls
  the viewer makes (bodies over 2 MiB are cut), so the scope gate, roles and audit log are not bypassed. Query strings are
  not redacted: a token in a URL is exported as it was recorded.
- *Organizer and tags.* Notes, tags and the status of kept requests are text a tester wrote; they are shown as text.
  Bulk tag changes and the Organizer need the tester role, are capped (5,000 flows per call, 32 tags of 64 characters),
  and are not audited because they change no scope, rule, account or token.
- *Passive scanner (`bosun-scan`).* A hostile target controls every byte the scanner reads. The rules only read
  recorded flows: they send nothing, so they need no scope-gate check. They cap what they read (1 MiB of a body, 256
  headers, no compressed bodies), copy only short, truncated strings into an issue (the cookie name, a header value of
  at most 120 characters, the path without its query string, so tokens in URLs are not copied), and run behind
  `catch_unwind` so a rule bug skips one flow instead of stopping the scanner. Issues are capped at 50,000 per project
  (past that only the counts of known issues grow), and the queue is a mark on each flow in the project file, so a flood
  of traffic cannot grow memory: the scanner works through it in batches of 32 on its own thread and pauses between
  batches so the recorder's writes are not starved. The UI shows an issue's text and the matched excerpt only as text
  (`<mark>` around the range, never `{@html}`). Reading issues needs the viewer role; changing a status and starting a
  rescan need the tester role and are audited (`issue.status`, `issues.rescan`).
- *Check language and passive checks (`bosun-checks`).* A check is data from a file or an import, so it is untrusted
  like the traffic it runs on. The loader (`lang::parse`, `nuclei::import`) reads at most 256 KiB, refuses unknown
  fields, wrong versions and anything past fixed caps (32 matchers, 64 patterns each, 8 requests, 16 paths), builds
  regexes with the `regex` crate (linear time, 1 MiB size limit) and lets a YAML document expand only as far as the
  parser's alias budget allows. A check cannot run code, and a request path must start with `{{BaseURL}}` or `/`, so a
  check cannot send a request to another host; the variables are a fixed list and an unknown one is an error. Nuclei
  features that would change what a check means (raw requests, payloads, `dsl`, flows, other protocols) are refused by
  name, not dropped. Matching reads a body only when it is stored uncompressed, up to 1 MiB, and a part that cannot be
  read never matches (negative matchers included). Findings copy only short strings (hosts of mixed-content URLs, claim
  names of a JWT, library versions, extracted values cut at 120 characters), never a token, a password or a query
  string. The loader is fuzzed (`check_language`). The code checks run behind the scanner's `catch_unwind`. Active
  checks (WP-54) are sent by the scan engine and go through the scope gate like every other tool: a stored check with `requests` only describes requests, each is expanded against the target's own origin (a request whose URL would not start with that origin is not sent), and one that uses `{{interactsh-url}}` needs the scan's OAST session and is matched only against the callback its own tag names.
- *Custom checks (WP-50).* A project can store its own passive checks (`/checks`, table `checks`). The text goes
  through the same loader and caps as above before it is stored (256 KiB, 200 checks per project, a `passive` section
  required, ids of built-in rules refused) and is compiled again when the scanner loads it, so a file edited by hand
  gets the same validation; a check that no longer loads is skipped and logged. A custom check is data: it cannot send
  a request or run code, and it only reads recorded flows, so it needs no scope-gate check. Reading needs the viewer
  role; validating, adding, replacing, switching and deleting need the tester role and are audited (`check.add`,
  `check.update`, `check.enable`, `check.delete`). The UI shows the YAML only in a textarea and the loader's message as
  text. What a check extracts is cut at 120 characters like a built-in's.
  The `jwt-weak-secret` check verifies a token's HMAC against a short fixed list of common secrets (no cracking, no network); it reports that the secret is on the list but never copies the secret or the token into the issue.
- Held intercept items are released if the client goes away, and interception always starts off after a restart.

- *Hostile import files (WP-60).* `POST /import` reads OpenAPI/Swagger (JSON or YAML), GraphQL introspection,
  Postman, HAR, URL lists and Burp XML, all attacker-controlled when the file comes from a target or a third
  party. Input is capped at 32 MiB, at most 2000 requests come out of one import, bodies are cut at 1 MiB, and
  JSON/XML nesting is limited. YAML anchors and aliases are refused before parsing (no alias expansion, so no
  "billion laughs"); the XML reader never resolves entities: a DOCTYPE that declares one is refused, and so is any
  reference beyond the five predefined and numeric ones (no XXE, no entity expansion). `$ref` is followed only
  inside the same document and to a bounded depth; nothing is fetched. Every parser has a fuzz target
  (`import_formats`). The UI's Import panel shows the pasted text, the hosts and the request lines only as text
  (never as HTML) and previews with a dry run first; the hosts are listed so the scope can be checked before a tab
  is sent, which still passes `Gate::check`.
- *Pasted curl commands.* `POST /tools/curl/parse` (`bosun_import::parse_curl`, shared by the UI and the CLI) turns
  pasted shell text into request drafts. The text is attacker-influenced (a "copy as cURL" from a hostile page, a
  command from a write-up), so the parser only parses: it sends nothing (a draft is sent later from the Repeater
  or the CLI, through `Gate::check`, like any other request), expands nothing (`$VAR`, `$(...)` and backticks stay
  literal text) and **never opens a file**. A command that would make curl read one is refused whole and listed
  under `rejected`: `-d`/`--data`/`--data-binary`/`--json @file` (and `@-`), `--data-urlencode @file` and
  `name@file`, `-F name=@file` and `name=<file`, `-T`, `-K/--config`, `-n/--netrc`, `--netrc-file`, `-H @file`,
  `-b file`, `< file`, and every URL that is not `http` or `https` (`file://`, `ftp://`, `gopher://`...);
  `--data-raw @x` and `--form-string` are literal text, as in curl. Options that would change how or where a
  request travels are ignored and listed, never applied: proxies, TLS verification, client certificates,
  `--resolve`, `--connect-to`, interfaces, protocol versions, redirects, and options that write files (`-o`, `-c`,
  `-D`); unknown options are ignored and listed too. Headers that describe the connection or that the sender sets
  itself (`Host`, `Content-Length`, `Connection`, `Keep-Alive`, `Transfer-Encoding`, `TE`, `Upgrade`, `Trailer`,
  `Proxy-*`), HTTP/2 pseudo-headers, and names or values with control characters are dropped with a reason, so a
  pasted line break cannot split a header. An explicit `Authorization`/`Cookie`/`User-Agent` header beats the
  option that would set the same header; `-u` with `--digest`/`--ntlm` is not downgraded to Basic. URLs are
  validated (no whitespace or control characters, http/https, a host) and shown in the parser's own form when it
  reads them differently from how they were typed; query data is percent-encoded where it cannot be sent. The
  input is capped at 256 KiB (the route's body limit too), a request body at 1 MiB, all bodies of one paste at
  16 MiB and the requests at 100, because a short `-F` field grows when written out. The route needs only the
  viewer role (it computes on the text and touches no state) and writes no audit entry. The parser has a fuzz
  target (`curl_parse`) with the ported curl test corpus as seed inputs, and a property test that it never panics.

### Elevation of privilege

- Roles: viewer (read), tester (change scope, rules, intercept), admin (accounts, audit, proxy listeners and live
  proxy settings: they decide who can reach the proxy and how much it holds). Every handler checks the role it
  needs. API tokens carry their owner's role. Settings that cannot change safely while running (upstream proxy,
  upstream TLS verification, memory budget, intercept queue limits, the configured address) are refused with 409
  rather than half applied; removing a listener leaves connections it already accepted to finish.
- *Interface preferences and the scope label.* `GET /me/prefs`, `PUT` and `DELETE /me/prefs/{key}` need the viewer
  role and always act on the caller's own account (there is no user id in the path, so one user cannot read or change
  another's; the rows are deleted with the account). A read-only API token cannot write (every non-GET request from
  one is refused). Preferences are data, not configuration: they change none of scope, rules, accounts or tokens, so
  they are not audited. Only ten fixed keys are stored (anything else is a 400); a value is at most 16 KiB of JSON and
  16 levels deep and one user's set at most 64 KiB, so a user cannot fill the account database. The web page reads
  a value only through a validator that keeps known types and clamps numbers and picks from fixed lists, and a
  preference reaches the page as a design-token choice via the `css` action, never as markup or raw CSS, so a hostile
  stored value (for example from an API token) cannot inject script or style. The scope label (`PUT /scope/label`,
  tester, audited as `scope.label`) is a name of 1 to 60 characters without control characters and one of eight fixed
  colours; it is a project setting beside the scope, rendered as text. `GET /scope/summary` reads counts only.
- *Out-of-scope traffic from tools.* Every request from Repeater, Intruder, the scanner, the crawler and plugins
  goes through one gate (`bosun-scope`) that refuses out-of-scope targets and honours a global stop switch. The
  proxy itself is exempt: it forwards what the user's own browser asks for. The exception is a reverse listener
  (see "Proxy modes: the reverse listener and the TLS key log"), whose traffic comes from outside and is checked.
- *Imports send nothing of their own.* The importers only produce request definitions; they open no connection
  (not even to fetch a `$ref` or a server URL). The one fetch is explicit: a GraphQL import with `introspection_url`
  POSTs the standard introspection query to that URL through the Repeater's engine, so the scope gate (scope, kill
  switch, rate limit, protected networks, the Repeater's out-of-scope setting) decides first; an out-of-scope
  endpoint gets 403 and no connection. The answer is parsed like a pasted file, never rendered, and the import is
  audited with the URL. HAR and Burp responses are stored as flows (source `import`) only when `store_responses` is
  set: they are target-controlled bytes like any recorded response, shown only in the sandboxed viewers, and nothing
  is sent. Items are saved as Repeater tabs, and a tab is sent
  only when a tester sends it, through the same scope gate as any Repeater request. Imported items are validated
  (absolute http/https URL, method token, no control characters in header names or values, framing headers
  dropped) so a crafted file cannot smuggle a second request or header. The reply lists the hosts involved so the
  scope can be checked first. The import needs the tester role and writes an audit entry (`import.requests`).
- *A scoped name pointed at the machine Bosun runs on (SSRF, DNS rebinding).* The gate resolves the name itself and
  returns the addresses the tool must connect to; tools never resolve again. It refuses loopback, link-local (which
  includes `169.254.169.254` and the IPv6 metadata address), unspecified and multicast addresses, IPv4-mapped IPv6
  forms of those, and the host's own networks when the server lists them. One internal address among several
  answers refuses the whole name. Only an include rule that names the address literally, or sets `allow_private`,
  lifts this, and the Repeater's "send out of scope" choice does not. A per-host rate limit sits in the same gate.
  Open: the server does not yet fill in its own networks (WP-23), so in container mode only the address classes
  above are refused.
- *Raw sends (`bosun-http`).* The raw request engine is the one place tools send bytes (HTTP/1.1, HTTP/2 frames,
  WebSocket frames). It calls the gate, connects only to the addresses the gate returned and never resolves a name
  itself. Behind an upstream proxy it asks the proxy for the pinned IP address, not the name, and it uses the
  proxy's loop guard, so a request aimed at Bosun's own listeners is refused. Responses are read under the memory
  budget and a per-message cap (16 MiB by default; the rest is cut off and marked truncated). Framing is scanned
  without trusting the server: a bad chunk size, a short body or an oversized frame ends the read with an error
  and keeps what arrived. WebSocket frames from the server are capped in size per frame.
  - *Redirects* are off unless asked for. Each hop goes through the gate, so a redirect to an out-of-scope or
    internal address is not followed and the chain says why; credentials are dropped when the host changes.
  - *HTTP/2 plans* may be malformed on purpose, but their `HEADERS` frames are decoded to read the `:path`, and
    every path goes through the gate; a plan whose header blocks cannot be decoded is refused rather than sent
    unchecked. HPACK decoding uses `fluke-hpack`, which panics on some cut-off blocks; a structural check runs
    first and a panic is caught, so server bytes cannot take the caller down.
  - *HTTP/3 (QUIC, `send_h3`; WP-74).* The Repeater can send over HTTP/3 to an `https` target. The path goes through
    the gate and the connection goes to an address the gate pinned, over UDP; each pinned address is also checked
    against Bosun's own listeners, so a send aimed back at the proxy or the API is refused. HTTP and SOCKS5 upstream
    proxies do not carry UDP, so with one configured an HTTP/3 send fails instead of going around it. The QUIC
    stack (`quinn`, `h3`) writes the frames, so a malformed request cannot be sent this way (a header it refuses is
    refused with a message), and 0-RTT is never used because a replayed request is not a risk to take. TLS 1.3 only,
    ALPN `h3`, the same certificate checking, SNI override and client-certificate rules as TCP. The response is read
    under the memory budget and the per-message cap, and the response header section is capped at 256 KiB.
  - Certificate checking is off by default for tools, because test targets often have bad certificates;
    `verify_tls` turns it on.
  - *Connection reuse and multiplexing.* Pooling is off unless a send asks for it. The gate is asked on every
    send, whether or not a connection is pooled, and a pooled HTTP/1.1 connection or the shared HTTP/2 connection
    is used only if its peer address is one the gate has just pinned for that name, so a name that now resolves
    elsewhere (DNS rebinding) never reaches an old connection. A connection is also keyed by scheme, host, port
    and whether the certificate is checked, so a send that asked for checking never rides one made without it.
    Only a connection the last exchange left clean goes back (no `Connection: close`, framed body, no extra
    bytes); idle ones expire after 30 s, are checked for liveness before use and are dropped when a project is
    opened. A stale one is retried once, for idempotent methods only, and not when the request ran out of time;
    any other method takes only a connection used within the last second. At most 8 idle connections are kept per
    target. The scanner's tests reuse connections; a request it sends without the session gets one of its own. The HTTP/2 driver keeps both flow-control
    windows, honours the server's stream limit, reserves response bytes from the memory budget as they arrive,
    cuts off a response over the cap with `RST_STREAM`, cancels streams whose caller gave up, and stops using a
    connection after `GOAWAY`. A batch passes the gate for every `:path` before any byte is written.
  - The framing code has a fuzz target (`raw_framing`).
- *The Decoder and Comparer API (`/decoder/apply`, `/decoder/smart`, `/comparer/diff`).* Pure computation on bytes in the
  request: nothing is fetched, stored or sent, so the viewer role is enough. The risks are memory and CPU, so the input
  is capped (4 MiB; 1 MiB per side for a diff), every step's output is capped at 4 MiB (a decompression bomb ends the
  chain with an error), a chain is at most 16 steps, intermediate outputs are returned truncated, the diff table is
  capped (very different large inputs are reported coarsely) and the work runs off the async threads. The codecs are
  in `bosun-codec` (no I/O), covered by property tests and the `codec` fuzz target. Output is data for display as text;
  the UI never renders it as HTML.
- *`bosun decode`.* The Decoder's chain on stdin or a file, in the user's own process: no engine, no network, no
  account. Input and every step's output are capped (`--limit`, 16 MiB by default), so a decompression bomb ends the
  chain with exit code 2. MD5 and SHA-1 are offered to match what targets compute, not for anything Bosun protects.
- *The host analysis (`/analysis`).* Read-only on stored requests, so the viewer role is enough; it sends nothing
  and writes nothing, so it needs no gate check or audit entry. Cost is bounded: at most 20,000 requests are read,
  a request body only up to 64 KiB, and the result holds at most 5,000 endpoints and 5,000 parameters with a few
  short example values each. The work runs off the async threads. Every name, path and value in the result is the
  target's text; the UI shows it as text only, and a link back to the history only fills the filter bar.
- *The client commands (`bosun login`, `status`, `repeater send`).* They are clients of the API like any other: the
  server checks the role, the scope gate, the audit and the recording, so the CLI adds no way around them. `login` reads
  the password from stdin, makes a 90-day API token and signs the session out again; the token is kept in
  `profiles.json` in the client directory, created readable by its owner only (0600 on Unix; Windows relies on the
  profile folder's ACL). A token in the environment (`BOSUN_TOKEN`) wins over the file. Where the OS has a keychain (Windows Credential Manager, macOS Keychain, the Secret Service on Linux) `bosun login` keeps the token there instead and the file holds only the server address; with no keychain it falls back to the file, with a note. `BOSUN_KEYCHAIN=off` forces the file.
- *The local admin commands (`bosun project`, `token`, `user role|delete|sessions`, `audit`).* They work on the data
  directory directly, so they are as trusted as the account that can read it: whoever can run them can already read the
  data key, the account database and every project. They add no remote surface. They write the same audit entries as
  the API (account, role, session, token and project changes; imports that were refused), with no user name and
  "via CLI" in the detail, and a project that a running engine holds is refused (exit 3) instead of being opened a
  second time, by the same lock the engine uses. Deleting a project or an account asks for the name to be typed, or
  `--yes` when there is no terminal; the last admin can neither be demoted nor deleted. `token create` prints the
  token once on stdout (only its hash is stored), so keep it out of shared logs. Imports use the same rebuild as the
  API (`import_foreign`), never opening the file in place. `serve --no-ui` runs the proxy and recorder without the
  UI/API listener or accounts. A password typed at a terminal is not echoed.
- *The Repeater API (`/repeater/send`, `/repeater/ws`, `/repeater/settings`).* Sending needs the tester role; reading the setting,
  the viewer role. Every send goes through the gate with the Repeater's policy: out-of-scope targets are refused
  unless the setting is on, and the setting starts off, is not stored in the project, goes back off whenever a
  project is opened, and changing it is audited. Each send is audited (target, count, mode) and recorded as a flow
  with source `repeater`, so nothing the Repeater sends is hidden from history. The kill switch stops it. Counts
  are capped (100; 50 for a single-packet batch), and so are the request (4 MiB) and, by the engine, the
  response. `/repeater/ws` takes the same role, gate, audit and recording: the handshake goes through the gate with
  the Repeater's policy, and frames are capped (100 sent, 1 MiB each, 200 read, at most 10 s of listening) and
  stored as the flow's messages. A connection lasts one call and is closed before it returns. Tabs are saved in the project (`/repeater/tabs`, viewer to read, tester to write: at most 100 tabs and 8 MiB,
  each an object; responses are not stored). A request can hold credentials, but so does every flow in the same file,
  and the project file is already the place those live, with its permissions, export and backup rules.
- *The Sequencer API (`/sequencer/analyze`, `/sequencer/capture`, `/sequencer/capture/{id}`, `.../stop`).* The
  analysis is pure computation on strings (`bosun-sequencer`, no I/O): viewer role, at most 10,000 tokens of 1,024
  characters and 4 MiB in all, FIPS blocks capped at eight, run off the async threads, covered by property tests and
  the `sequencer` fuzz target (which also feeds the token extractor hostile responses and patterns). A live capture
  needs the tester role and is a series of requests sent by the Repeater's engine, so each one goes through the
  gate with the Repeater's policy (scope, kill switch, per-host rate limit: a rate-limit refusal is waited out a
  second at a time, any other refusal ends the capture as failed), is recorded as a flow with source `repeater`,
  and the capture is audited (target, count) as is its stop. The number of requests is capped (5,000), so is the
  request (1 MiB) and the pause (10 s); at most two captures run at once and eight are kept in memory (not in the
  project; they are gone on restart); a stop switch ends one after the request in flight, and ten failures in a row
  end it. A body pattern is a regular expression run by the `regex` crate (no backtracking; 512 characters, compiled
  size capped) over the response, and an extracted token is cut at 1,024 characters. Tokens are session secrets: they
  stay in the server's memory and the page, are not written to the project, and are exported only when the user
  saves the result (which holds per-position statistics, not the tokens).
- *The Intruder API (`/intruder/*`).* Planning, starting, stopping and deleting an attack need the tester role;
  listing attacks and reading results, the viewer role. Every request goes through the gate as source `intruder`
  (an automated source), with no out-of-scope setting at all: a target outside the scope fails the attack at its first
  request. The per-host rate limit applies on top of the attack's own concurrency (1 to 64) and delay; a request the
  limit holds back is retried for up to 60 seconds, never dropped, and the kill switch ends the attack as stopped.
  Starting, stopping and deleting an attack are audited (target, type, request count), and each request sent is
  recorded as a flow with source `intruder`. An attack is bounded before it starts: at most 1,000,000 requests, 20
  positions, 200,000 list items, a 1 MiB request and 64 KiB per payload, and at most 3 running at once; payload and
  grep patterns are regular expressions run by the `regex` crate (linear time), and brute-force and number
  sources are generated by index, so a large set costs no memory. Stopping drops the requests in flight; changing
  or closing the project stops every attack first, and an attack found running when a project is opened is marked
  interrupted. Results (payloads, status, length, time and grep values from the response) are kept in the project
  file, a row at a time, so they hold what the target sent back and are shown only as text in the UI; a CSV export
  puts a quote before any cell that a spreadsheet would run as a formula (the server-side export, `GET /intruder/attacks/{id}/export`, does the same and is capped at 250,000 rows; it needs the viewer role, changes nothing and so writes no audit entry). A history query (`q=`, the WP-75 language) on results or the export is parsed by the same total parser and compiled to SQL with bound parameters only, over the flows the results point at, with the same five-second limit as the history list. Payload lists loaded from a file are read
  in the browser and sent as text. The request template and payload sets parser has a fuzz target (`intruder_plan`).
- *`bosun scan` (CI).* It is a client of the `/crawl/*` and `/scan/*` API, so the gate, the roles and the audit log
  apply as for the UI. Without `--server` it runs its own engine on loopback ports in a fresh data directory (mode
  0700, removed at the end) with a single-use login ticket, so nothing else can sign in to it. It puts only the
  target URL's host and port (and `--also-scope` hosts) in the scope; `allow_private` is set only by
  `--allow-private`, so a public name that resolves to a local address is still refused. Against a remote engine it
  adds that one rule to the existing scope and removes nothing. Imported requests and crawled links are untrusted:
  the ones outside the scope are refused by the gate and never sent. A file or a
  recording names writes nobody agreed to, so from `--import` only reads are sent (`GET`, `HEAD`, `OPTIONS`, GraphQL
  queries); `POST`, `PUT`, `PATCH` and mutations need `--post-forms`, `DELETE` and anything else `--test-system`. The
  method is what the file says: a server that changes data on a `GET` is not protected by this. `POST` forms are scanned only with
  `--post-forms`. Findings and SARIF are written as text; the exit code comes from the severities of the findings.
  The in-process engine serves no web UI, so the loopback listener offers only the authenticated API. The SARIF is
  asked for by scan id (`/issues/report?scan=`, viewer role like the rest of the report): the issues are picked by
  fingerprint from the scan's own findings, so another scan's or the passive scanner's issues are not disclosed into
  a CI artifact; an unknown id is a 404. It reads events from `/events`, which carry counts only, never content.
- *The browser crawler (`bosun-browser`, WP-53; API `POST /crawl/browser`, `bosun crawl browser`, the Spider panel's
  "Use a real browser").* A real browser runs the target's scripts, so the page is hostile and a page can make
  requests of its own. Every request the browser makes (the navigation, scripts, images, frames, redirects) is held
  with CDP `Fetch.requestPaused` and checked by `Gate::check` as source `crawler` before it is continued; a refused
  one is failed inside the browser, a failed check or a crashed check fails closed, and the refused URLs are listed
  as out of scope. WebSocket requests are not visible to `Fetch`, so `ws://*` and `wss://*` are blocked outright.
  Each page has its own browser context (cookies and storage are not shared between tasks and are discarded when the
  connection closes). Links the DOM yields are checked against the scope before they are queued, as the spider does,
  and the crawl is bounded by depth, pages (at most 5,000 through the API) and concurrency (at most 8). The API
  needs the tester role and writes an audit entry (`crawl.browser.start`, which says when the browser sandbox is
  off); stopping uses the spider's audited stop. The DevTools endpoint is full control of the browser: the browser
  listens on `127.0.0.1` with a port the system picks, the WebSocket transport accepts only `ws://` to localhost and
  127.0.0.1/::1, and caps a message at 16 MiB. Everything read back from the browser (CDP messages, and the DOM
  snapshot a page's own script output goes into) is untrusted and has caps and a fuzz target (`cdp_messages`).
  *Pace and crawl limits.* `--rate N/period` (API `rate`) makes every request of a crawl or scan wait for its slot, per
  host, and a `429` (or a `503` with `Retry-After`) halves the speed and holds the host off for the time it asks
  (at most two minutes). It only delays sends: each one still goes through the gate. A `--browser` crawl is not paced
  (the browser makes those requests); the scan after it is. The crawlers skip addresses that look like a loop (a
  segment three times, more than 16 segments, a very long query) and stop after 30 pages of one shape
  (`/product/{id}`); both counts are in the crawl report.

  *Request headers on the browser crawl.* `headers` (`bosun scan --browser -H ...`) give the crawl a login: a `Cookie`
  header is set as cookies for the page's host, any other header goes out as an extra header on every request the page
  makes. They are applied before the first load. The browser's every request still goes through the gate, so the
  headers reach only hosts the scope allows; the audit entry says "with request headers" and never records the values.

  *Form submission (opt-in).* By default a page's forms are only listed. With `submit_forms` (CLI `--submit-forms`;
  `bosun scan --browser --post-forms` sets it) the crawler fills each form that a script handles with made-up values
  (`bosun@example.com`, `Bosun-Test-1`, `bosun`) and clicks submit, up to five forms a page. That is a real `POST`
  or `PUT` to the target, so it is tied to the same consent as `--post-forms`, goes through the same gate check and
  is named in the audit entry (", forms submitted"). The request it makes is recorded as a call, never replayed by
  the crawler itself. `bosun scan` also posts each form once, to learn the cookies it sets.
  Under the same consent the crawler clicks up to ten buttons a page that submission does not reach, one load each.
  A button (the same tag, attributes, text and form target) that has sent nothing new on two pages is not clicked
  on the pages after them.
  A click runs whatever the page's script does with the scan's login, which may change or delete data. Buttons whose
  text, name, id or label says delete, remove, clear, erase, wipe, purge, reset, sign out, pay, payment, checkout,
  buy, order, purchase, donate, deposit, withdraw, transfer, send, unsubscribe, deactivate, revoke, terminate, shut
  down or reboot are left alone and dialogs are answered "no", but a label list cannot know every destructive button
  (and these words are English): use a test system.
  *DNS rebinding.* The gate resolves a name and approves the addresses, but a browser resolves on its own, so a
  hostile DNS server could answer the gate with a public address and the browser with `127.0.0.1` or the metadata
  address. Bosun therefore resolves every start-URL host and every literal host of the scope's include rules through
  the gate before it starts the browser, and starts it with `--host-resolver-rules` that map each approved name to
  the one address the gate approved and every other name to "not found" (`MAP * ~NOTFOUND`); `--no-proxy-server` (a
  proxy would resolve names itself) and WebRTC's direct UDP policy are set too. Names that are not plain host
  names are never written into the rules (the rules string is comma separated). A name the crawl meets later that
  was not resolved up front does not resolve and its requests fail; that is the safe direction, and a wildcard scope
  rule is only usable through start URLs on its hosts. The per-request gate check still resolves again and can only
  narrow. The pin lasts as long as the browser (one crawl). IP-literal hosts are mapped to themselves. A regression
  test against a real browser shows the approved name resolving and `localhost` not, with the policy wide open.
  *Launch.* Bosun starts the browser from an empty environment plus the allowlist of `bosun-api`'s `child` module
  (`BOSUN_*`, so never the data key), with its own profile directory under the system temp directory (mode 0700,
  removed when the browser stops or the server drops it), stdio to null, the browser's own sandbox on, and the
  process killed when the crawl ends or the server drops it. `browser.no_sandbox` turns the browser's sandbox off
  for containers where it cannot start; leave it off elsewhere. *Seccomp.* `deploy/seccomp/bosun-browser.json` is a
  Docker/Podman profile for the container that runs the browser (`--security-opt seccomp=...`). It is a deny list
  on top of "allow": kernel module loading, kexec, ptrace and `process_vm_*`, `bpf`, `perf_event_open`, keyring,
  `userfaultfd`, `open_by_handle_at`, `io_uring`, swap, clock and reboot calls return EPERM. It deliberately keeps
  `clone`, `unshare`, `setns`, `mount`, `pivot_root` and `chroot` because Chromium's namespace sandbox needs them
  (the stock profile blocks them without CAP_SYS_ADMIN; the kernel still confines them to the browser's own user
  namespace), which makes it weaker than a tailored allow list. It was run under rootful Docker with Chromium's
  sandbox on as a non-root user; a CI job (`seccomp-browser`) runs it against a real Chromium under Docker and rootless Podman, and checks that the stock profile fails, but its Podman step has not run yet; rootless Docker is not tested, and Bosun does not install a
  seccomp filter into the process itself (that needs `unsafe` or a new dependency). *Provisioning.* `bosun install-browser` downloads Chrome for Testing (asks first
  unless `--yes`). The URL, size and SHA-256 are pinned in the release; the download is HTTPS to Google's storage
  bucket only, follows no redirect, is cut off at the pinned size, and is deleted without unpacking when the hash
  differs. It is a request Bosun makes for itself, so it does not pass the scope gate. Unpacking is capped at 20,000
  entries and 2 GiB, refuses names that leave the directory, and happens in a new directory that replaces the old
  browser only on success, and only after the unpacked archive has an executable file at the platform's expected path. The settings page's Download and Update buttons run the same install through `POST /api/v1/browser/install`: admin only, one at a time, audited as `browser.install`, with the same pinned URL and hash (the request carries no URL or version, so the caller cannot choose what is downloaded). `GET /api/v1/browser` (tester) shows the browser's path and version. *Recording.* Each request the browser made and was allowed to make is stored as a `crawler`
  flow, built from the DevTools `Network` events (method, URL, headers as DevTools reports them, status, size, and
  the decoded body of text responses, up to 256 KiB each and 8 MiB per page load; binary bodies are never kept).
  What the target sends in those events is untrusted: every list and string is capped (2,000 exchanges per page,
  100 headers, 4 KiB per string), header names and values are stripped of CR, LF and NUL before they are written
  into the stored message, and requests the policy refused (never sent) are not flows. The flows are an
  approximation of the wire (HTTP/1.1 framing built from DevTools' view; the browser's own `Host` and some headers
  may be absent), so a replay from the Repeater goes through the gate like any other request. Fragment routes
  (`#/about`, `#!/about`) are crawled as pages of their own, since single-page apps keep their routes there; plain
  anchors (`#top`) are not. Pages are never rendered in the UI's origin.
- *The spider (`bosun-crawl`, API `/crawl/*`, `bosun crawl run`, the Spider panel).* Every request, `robots.txt` and sitemaps
  included, goes through `Engine::send` and so through the gate as source `crawler` (an automated source: out of
  scope is refused, never prompted). Links are also checked against the scope before they are queued, so an
  out-of-scope link is listed in the report and not requested; the gate stays the guarantee. Redirects are not
  followed by the engine: a `Location` is a link like the others, so every hop is checked. A script that names a source map
  (`sourceMappingURL`) gets that file asked for too, as any other resource it links, when resources are followed. The target's pages decide
  what gets requested, so the crawl is bounded: depth, a page limit (at most 1,000,000), a concurrency of 1 to 32,
  a response cap per page, only `http` and `https` links, and the per-host rate limit is waited out (up to 60
  seconds a request) and never bypassed; the kill switch ends the crawl. `POST` forms are listed and not sent unless
  the tester turns that on, since a form can change data; `GET` forms are sent with the values the page gives
  them. `robots.txt` is obeyed by default (what it hides is still listed) and its patterns are matched in linear
  time. The HTML, robots and sitemap readers take untrusted input and have a fuzz target (`crawl_html`). Extra
  headers (such as a session cookie) are refused if they hold a line break. The API: starting and stopping a crawl
  need the tester role, listing and reading results the viewer role; start and stop are audited (start URLs, depth,
  page limit, and whether `POST` forms were on). The API caps `max_pages` at 20,000, runs at most 2 crawls at once and
  keeps the last 8 in memory only (nothing is added to the project file); the pages it fetched are recorded as flows
  with source `crawler`, which is how they reach the history and the site map. Page rows, forms and links are
  target content and are shown only as text in the UI. `POST` forms are sent only when the request sets
  `submit_post_forms` (an explicit checkbox in the panel, a flag in the CLI).
- *The active scanner (`bosun-active`, API `/scan/*`).* It sends attack probes (a quote, a marker with HTML
  metacharacters), so starting, pausing, resuming and stopping a scan need the tester role (listing and reading
  results, the viewer role) and each is audited (target count, strength, request cap). Every request goes through
  `Engine::send` and so through the gate as source `scanner` (an automated source: out of scope is refused, never
  prompted; the target is listed in `refused` and not contacted again). The per-host rate limit is waited out
  (up to 60 seconds a request) and never bypassed; the kill switch ends the scan. The scan is bounded: at most 2,000 listed targets (50,000 and 64 MiB when built from a crawl or history),
  40 insertion points per target, a concurrency of 1 to 32, an optional request cap (the caller's choice; by default there is none, so a real scan is never cut short)
  and a response cap; the API runs at most 2 scans at once, queues up to 50 in all (a 429 beyond that) and keeps the last 8 finished ones in memory. A waiting or running scan is kept in the project file (`scan_queue`) with its whole request sealed with the data key, because a login macro in it may hold a literal password and not only `{{vault:ID}}` placeholders; the row is removed when the scan ends. After a restart a waiting scan starts again without anyone asking (audited as `scan.restore`; it was accepted by a tester and its targets still pass the scope gate, which is checked per request), and one that was running is listed as failed. A scan can also be started on a schedule (`scan_schedules`, WP-84): the request is sealed with the data key exactly as a queued scan's is, a tester made it (`scan.schedule.add`, audited) and every run is audited as `scan.schedule.run`, so what runs unattended is what a tester approved, under the scope as it is at run time (the gate checks every request; a target removed from the scope is refused, not sent). A timer in the server starts due schedules through the same queue, so the two-at-once limit, the kill switch, the per-host rate limit and the request cap apply unchanged, and a schedule never has two scans in flight. The interval is 5 minutes to 30 days, at most 50 schedules, and a server that was off runs a due schedule once, not once per missed interval. A schedule whose stored request can no longer be read or no longer passes the checks is switched off and audited (`scan.schedule.disable`) instead of failing every 15 seconds. An OAST server named when a schedule is made is set for the project then (audited as for a scan); a run uses the project's OAST settings, so the schedule holds no copy of its address. Every finished scan leaves a run in the project file (`scan_runs`: check, title, severity, URL and insertion point of each finding, the last 200 runs; no payloads or response text), and `GET /scan/diff` compares two. A schedule may instead use a cron expression (UTC, parsed by a hand-written, fuzzed parser; runs at least 5 minutes apart) and the same limits apply. When a scheduled scan ends, notifications go only to destinations an admin configured (`PUT /notifications`, audited as `notifications.update`; a tester cannot add one, so a target or a lower role cannot make Bosun send findings somewhere new). The decision for this path: it is not `Gate::check` against the target scope but an explicit, audited allow list, as for issue trackers. The list is exactly the configured destinations' hosts, applied with `Gate::restricted_to`, so the kill switch, the per-host rate limit and the refusal of private addresses still apply: a host name that resolves to loopback or a private network is refused unless that destination says `allow_private`, while a literal IP address in the URL is the admin's explicit choice (as in a scope rule). A URL has no credentials, query or fragment; a credential is a vault entry sent as a bearer token and opened for the one request. Each send and each failure is audited (`notify.send`, `notify.fail`, `notifications.test`) with the destination's name and host only, never the URL path (which may hold a secret) or a credential, and `GET /notifications` is admin-only for the same reason. A message holds the schedule name, counts, and for up to 20 new findings the check, title, severity and URL, each cut to 200 characters with control characters removed; that text comes from the target and goes only to the configured destination (never rendered in the UI), and the Slack format escapes `&`, `<` and `>` so it cannot trigger a mention. No payload or response text is sent. A notification is sent after the run is stored, in its own task, so a slow or dead destination delays nothing and cannot fail a scan. Opening another project stops the running scans and drops the waiting ones from the list, so a scan never runs under another project's scope; their rows stay in their own project. A stopped waiting scan never sends a request. A scan can also be asked to test history requests (`from_flows`) or a crawl (`from_crawl`): the engine builds the requests when the scan is accepted, keeps only those inside the scope and not at an internal address the rule does not allow (the gate still checks every request sent), and seals them with the rest of the request. A history request is replayed with its cookies and `Authorization` header, so a tester can have the scanner act with any session recorded in the project; this is the same reach Repeater already gives that role, and the audit entry says where the targets came from. Recorded bytes are untrusted: what cannot be sent again as it was (binary body, a body cut at the recording limit, tunnel, malformed head) is left out, never repaired (`flow_target` fuzz target). With POST forms included, upload forms are sent with a small text file of Bosun's own, once per probe of their other fields, so a scan can leave files in the target; field names taken from the target's pages cannot add part headers. Before it tests insertion points the scan reads each distinct page once with a plain GET (a body-less request through the same gate, counted as a request) and tests the cookies the server sets as insertion points, as a browser would send them back; a GET changes nothing, and the cookie values it learns are sent only to that target. Pause holds every
  request that has not started. Targets, cookie values and headers are checked for line breaks, so a target cannot
  smuggle a header; probe values are percent-encoded in the query, form and path. The built-in checks prove a finding from the answer (a database error that a doubled quote does not repeat; the
  marker returned unescaped in an HTML page; a computed number, a delay that a sleep of zero does not cause, a
  system file, a header only the probe could have named, an origin or host of the scanner's own choosing coming
  back). Probes are a quote, a marker, template and shell arithmetic, short sleeps (2 seconds, at most a few
  per insertion point), dot-dot paths, and `Origin`, `Host` and `X-Forwarded-Host` headers; none runs a command of
  the scanner's choosing, and the hosts it plants end in `.invalid`. Redirects are read, never followed. The cache
  checks (WP-63) prove a finding from a second request: cache poisoning plants a `.invalid` name in an unkeyed header
  under a cache-busting query parameter and reports only if a request without the header gets it back; cache deception
  asks for a made-up `<path>/<marker>.css` as the signed-in scan and then as a stranger (no cookies, no credential
  headers, sent outside the scan's login), so no visitor can be handed a planted or private page, and a public page is
  never reported. The OAuth check sends a `redirect_uri` on `.invalid` names and reads the `Location`; redirects are never followed, so no code or token goes anywhere. The OIDC check reads one public document per host. The HTTP method and console checks ask each host once: `OPTIONS /`, `TRACE /` and one `GET` for each of six console addresses, without the scan's cookie or `Authorization`; no method that changes anything is sent. The session id check asks for a page as a new visitor and, when it sets a session cookie, asks 19 more times to judge the ids. The include, expression, stylesheet, link, mail and CSV probes are sent only where the input could carry that flaw; none runs a command or sends mail on its own (the mail probe is a line break and a made-up word, which an application that does send mail would put in the message). With a callback server, the mail check also adds a `Bcc:` address there, so an application with the flaw sends it a copy of one message. On a test system the CSV check saves a formula through each form and JSON field a write takes and then reads up to twenty downloads. Mass assignment changes a record, so it runs only on a test system or when named. The race check changes state (it sends the same POST, PUT, PATCH or DELETE 12 times at once and once more), so it is in the destructive list and runs only when named. Request smuggling is timing only and opt in: a `POST` with `Content-Length` and `Transfer-Encoding`
  that disagree is left unanswered for 4 seconds, twice, between ordinary requests; nothing is smuggled, but a back-end
  connection left waiting can take the first byte of another user's request, which is why TE.CL (and H2.CL, its HTTP/2 form) need high strength and
  the check needs naming. At medium strength and up a CL.TE hang is followed by a confirming request: a `POST` that ends in the start of a request for `/bosun-smuggle-<marker>`, then a `GET` of the page on the same connection (the back end may read the rest of the first body as the head of the next request, which on a shared back-end connection could be another user's; low strength and TE.CL stay timing only). On an https target that negotiates h2 it sends HTTP/2 requests with a `transfer-encoding` or a mismatched `content-length` the same way (a compliant server rejects them at once). A line break
  is sent only in query, form and path values, never in a cookie or request header. The check that saves data in
  the target (stored XSS and file upload, flagged `destructive` in `/scan/checks`) is off unless a scan names it in
  `checks`, and so is prototype pollution (not destructive, but its inert property cannot be removed without restarting
  the target and a bad recursive merge can disturb other requests: opt-in, decided in WP-55); the upload sends one text file named with a script extension and nothing else. The other core checks
  (XXE, JWT, deserialization, prototype pollution, GraphQL, session cookies, TLS) stay in-band: XXE asks for a
  system file or a missing one, never an outside host (the probes are an external entity, an XInclude, a parameter
  entity, and a JSON or form body sent again as XML); JWT forging and weak-secret guessing use only tokens the
  request already carries (the guess runs offline, a forged token is sent only to the URL it came from; a `kid` probe signs with an empty key and
  names `/dev/null`, a file that only holds nothing). The key
  confusion probe also reads the target's public key set (`GET /.well-known/jwks.json` and two other usual paths, on
  the request's own origin, through `Gate::check` like every request) and signs an HS256 copy of the token, with its
  claims unchanged, using that public key as the secret; the `jwk` probe signs a copy with a throwaway key it puts in
  the header. Neither changes claims, and both run only after a changed signature was refused. A `jku`/`x5u` probe
  (`active-jwt-jku-oast`) is out of band and only runs with an OAST session: see the OAST client section;
  deserialization probes are cut-off objects that cannot run code; GraphQL probes read `__typename`, the schema, 25 aliases and 25 directives of `__typename`, one query over GET, one as a
  form post, one with a syntax error, 500 aliases and 30 nested inline fragments on the root type to test the cost and depth limits (one request each, and the answer of an unlimited server is small) (never a mutation); prototype pollution (opt-in) sets one inert property with a random name, which stays in the
  target until it restarts. The NoSQL check sends a value as an operator (`[$ne]`, `[$eq]`), the code injection check
  an expression that only multiplies and prints two numbers, and the remote file inclusion check a `data:` address
  holding code that prints a product (no outside host). The CSRF check looks only at requests signed in by a cookie the scan was
  given. It asks for the page once without the session cookie, to see how it is set; only on a test system does it
  then send the change three more times, twice as written and once with a foreign `Origin` and `Referer`, which
  repeats a data-changing request (a `GET` change is also sent once to see that it does something).
  A scan with discovery (`discover`, on by default on a test system) asks for up to 2,000 guessed names per host, with
  `GET`, in the directories of its targets, inside the scope, the request limit and the rate, signed in as the scan is;
  names that sign out are never asked for, and a `GET` that changes data on such a name is a risk of running it.
  The login checks try passwords, so they run only on a test system or when named, and on one login form of each
  server: two wrong passwords for a made-up name, `admin` against it (two, and two more for the made-up name if they
  differ), at most five well-known pairs (where one looks accepted, one more wrong password of the same shape and the
  pair again), and eleven wrong passwords for the second account. `admin` gets up to about six failed attempts, which
  can lock it on a server with a low limit, and the lockout check can leave the second account locked. The account
  the scan signs in with is never tried; when its user name cannot be read from the login, no well-known name is
  tried and the lockout check does not run. A scan signed in by a header given on the command line cannot know the
  name, so there `admin` may be the scan's own account: the well-known pairs are still tried. Attempts are made as a
  visitor, without the scan's session, unless the form is shown only to a signed-in user.
  A change-password form (password boxes only, three of them, or one for the current password) is filled with a value of its own in each box, none of them empty, by the
  crawlers and the scan alike, so sending it does not change the password. A form that also asks for a name or an
  address is a sign-up and is filled as before. Checks that rewrite one box can still make the two match.
  The TLS check sends bare ClientHello messages (no key exchange) and one ordinary
  handshake that accepts any certificate to read it; both go through `Gate::check` as source `scanner` and count
  against the request cap. Findings of these checks carry a point of their own (`jwt:alg-none`, `tls:rc4`) so that
  separate weaknesses of one URL stay separate issues. Findings become issues with the proving flow attached; the target's
  answers are target content and appear only as text. The target parser (URL, query, form, JSON) has a fuzz
  target (`active_targets`). The readers for XML values, multipart parts, GraphQL variables and Base64 or JSON layers
  inside a value (WP-54) are hand-written with fixed bounds (1 MiB per XML or multipart body, 64 values or parts, 64 KiB
  per nested value, no entity or DOCTYPE expansion, nothing fetched) and share a second fuzz target
  (`active_bodies`, which also runs the XXE probe builders and the JWT finder); a payload put into XML is escaped, so it cannot change the document's structure. The testbed (`bosun-testbed`) is intentionally vulnerable: it listens on loopback
  only by default, holds no data and is a test dependency, never part of the shipped binary.
- *Target content served by the API.* The body endpoints return raw stored bytes as `application/octet-stream`
  with `Content-Disposition: attachment` and `nosniff`, so a browser never interprets them in the UI's origin;
  the UI shows them as text or in the sandboxed render frame. Reads are streamed with an enforced size, so a
  corrupt or hostile project file cannot make a read run on or allocate more than a few chunks.
- *Upgrading a project or account file.* Each migration runs in one transaction, after the file is copied to
  `<file>.pre-v<N>.bak` (owner-only, like the file). A failed step leaves the file as it was. These copies hold the
  same secrets as the file and are not deleted automatically: remove them after checking the upgrade.
- `unsafe` code is forbidden in every crate.
- Containers run as nonroot on a distroless base, read-only root, all capabilities dropped.
- The desktop window exposes no Tauri IPC commands and may only navigate to the engine's own origin; the engine runs
  as a child process that ends when the shell does. The response-time hint times the exchanges a point already makes, adds two unmodified requests before the checks and one after, and, when one kind of input is clearly and steadily slower or faster, repeats it three times next to three unmodified requests and sends at most 60 more requests of the checks that kind of input belongs to. These go through the same gate, rate limit and request cap as every other probe; the hint is an `Info`, `Tentative` note and is never a finding, so it never changes a severity, a confidence or a failing exit code.

## Desktop updates (WP-22)

The desktop shell checks for a newer release and tells the user (`docs/desktop-updates.md`). It is the one place the
shell talks to the network, so it is small and has fixed limits.

- *Where it runs.* The check runs in the shell's own process, never in the webview. The updater plugin is registered,
  so its IPC commands exist, but the window's capability set stays empty, so the page cannot call them. The shell
  contacts only the compiled-in feed URL; a URL read from the feed is never shown in, opened by or navigated to by the
  webview, and the check refuses a file whose URL is not under `https://github.com/MacLeodTech/Bosun/releases/`
  even if its signature is good.
- *What makes an update acceptable.* A newer version only (a downgrade or the same version is never offered), for this
  platform, from the release host, signed with the update key whose public half is compiled in (`update-key.pub`). The
  signature is checked by the plugin before anything is run. The check only reports. Installing needs an admin's
  click and a second confirmation in Settings, and runs in the shell: `POST /desktop/update/install` (admin, audited as
  `desktop.update_install`, refused with 409 unless the status file shows an update waiting and updates on) passes one
  line, `install`, to the shell's loopback focus socket. The request carries no version or URL, so the caller cannot
  choose what is installed: the shell asks the feed again, applies the same refusals (updates on under policy, newer
  version, release host) and lets the plugin verify the signature before it replaces anything. A file that fails
  (bad signature, truncated, wrong platform, a signature that names no version or another version than the feed
  announces; `requireSignedVersion` is on, so an older release cannot be passed off as a new one) leaves the install as it was and ends in an `update.install_failed`
  event. Any local process can write to that socket, as it can already ask the window to focus; the worst it can do
  is start the install of an update that is signed, newer and from the release host, which the user has already
  been offered.
- *Who can turn it off.* Package installs (deb, rpm) never update themselves. Machine policy (Windows registry,
  macOS profile, `/etc/bosun/policy.toml`) beats the user, and a managed machine is off unless the user turns it on.
  With checks off the app makes no request. The check sends a plain GET and nothing that identifies the install.
- *The engine's part.* The engine reads `desktop-update.json` from the data directory and serves it read-only to a
  viewer; it never fetches anything. Text from the file (the notes, an error) is cut to a size and shown as text. The
  switch is `PUT /desktop/update/settings` (admin, audited, refused when policy decides it); the shell's events
  (`update.check`, `update.available`, `update.check_failed`, `update.refused`, `update.install_started`,
  `update.installed`, `update.install_failed`) are copied into the audit log as
  `desktop.update.*`, only from a fixed list of names. The events are copied when the status is next read, so an
  entry can be late but cannot be lost.
- *If the update key leaks.* Whoever has the private key and can publish to a release host path the app trusts could
  sign an update. The key lives only as the release secrets `TAURI_SIGNING_PRIVATE_KEY` and its password, plus an
  offline copy. A leaked or lost key means a manual reinstall for everyone, which is why the key is not kept anywhere
  else. The URL rule above means a leaked key alone is not enough: the file must also sit in this project's releases.
- *Not covered.* The feed and files travel over HTTPS from GitHub, so a compromised GitHub account that can edit a
  release is the same risk as for every other release file. OS code signing (Authenticode, notarisation) is separate and
  still waits for the owner's accounts.

## Lookout (the OAST server, WP-58)

Lookout (`crates/bosun-lookout`, binary `bosun-lookout`) records out-of-band interactions: a client registers a
session, gets a token, puts `<token>.<domain>` in a payload, and polls what hit that name. It is a different
program on a different, usually public, machine from the engine. This section is its own threat model; the rest of
this document does not apply to it, except that code comments refer here.

**What is protected.** (1) The recorded interactions of each client: they show which of a client's targets reached
out, and what they sent (headers, bodies, mail). (2) The client keys. (3) The host Lookout runs on, and third
parties it could be used against.

**Trust boundaries.** Every callback listener (DNS on UDP and TCP, HTTP, HTTPS, SMTP) is open to the whole internet
and trusts nothing it receives. The polling API is open to anyone who can reach it but answers only to a valid
client key. Lookout shares no code, files or credentials with the engine, and it has no access to project data:
the crate depends on no other Bosun crate, it has no data directory (only the optional ACME state directory, see "TLS from ACME"), and the engine pushes nothing to it. The
only thing a client learns from Lookout is its own interactions, and the only thing Lookout learns from a client is
a request for a token.

- *Guessing a token to read or plant interactions.* A token is 24 base32 characters (120 random bits from the OS
  generator), registered per session. Only a callback whose name contains a live token is recorded, so noise on the
  internet is dropped, never stored. Anyone who sees a payload (the target, anything on the path) knows its token and
  can plant fake interactions under it; they cannot read any, because reading needs the client's key. Findings built
  on an interaction therefore treat it as evidence that the name was resolved or fetched by someone, not as proof of
  which system did it.
- *Reading another client's interactions.* A session belongs to the client that registered it. Polling or deleting
  another client's token gets the same 404 as a token that does not exist.
- *Stealing or guessing a client key.* Keys are 256 random bits. Only their SHA-256 is in the configuration, so a
  leaked config does not give API access. The key is compared against every configured client in constant time.
  Failed authentications are rate limited per source address (10 in a burst, then one every five seconds by
  default), and a locked-out source is refused even with a correct key until it refills. The API is plain HTTP on
  its own port: keep it on loopback or a private network, or put a TLS reverse proxy in front. A key sent over the
  open internet in clear is exposed.
- *Memory exhaustion.* Everything is held in memory and expires. Limits, all configurable: sessions in total and
  per client; interactions per session (the oldest are evicted and counted in `dropped`); total bytes of stored
  interactions (further ones are dropped and counted); an HTTP body (16 KiB read, then the rest ignored), header
  and target lengths (2 KiB each, 64 headers); an SMTP message (256 KiB accepted, 16 KiB recorded), 100
  recipients, 300 commands and 1 KiB per line; a DNS message (1232 bytes); API request bodies (1 KiB). Sessions
  expire after 24 hours and interactions after one hour by default, so a client that stops polling cannot hold
  memory.
- *Connection and request floods.* Callbacks are rate limited per source address (IPv6 per /64): 20 a second with a
  burst of 100 by default; over the limit a DNS or SMTP peer gets silence and an HTTP peer gets 429, and nothing is
  recorded. The limiter tables are bounded: when full, idle entries go first, and a new source is refused rather than
  the table growing. Each TCP listener serves at most 512 connections at once and closes any connection after 30
  seconds, whatever it is doing; HTTP also has a 10 second header timeout (slowloris). A source that has no budget
  left spends none of the store's capacity.
- *Use as a DNS amplifier or open resolver.* Lookout never recurses and answers only names under its own zone
  (everything else is REFUSED, which is no larger than the query). A reply is at most the query plus one 16-byte
  record, responses are never answered, compression pointers are not followed, and EDNS is not echoed, so the
  amplification factor is below 2. It also answers over TCP, where the handshake rules out spoofed sources.
  Per-source limiting applies to UDP as well.
- *Use as a mail relay.* SMTP recipients must be under the zone, everything else gets 550. A message is never
  delivered, forwarded or bounced: it is recorded or dropped. There is no STARTTLS and no authentication, no
  outbound connection of any kind (but for the ACME client, when `[acme]` is on).
- *Hostile content in recorded fields.* Headers, bodies, DNS names and mail are attacker-chosen. They are stored as
  lossy UTF-8 text with caps, returned as JSON strings and never interpreted. DNS names show non-printable bytes as
  `?`. The client (WP-59) must treat them as it treats target content: show them as text, never as markup, and never
  follow anything in them.
- *Logs.* Lookout logs start-up, configuration problems and session deletions (client name and nothing from the
  token's traffic). It does not log callback contents or client keys.
- *Parsers of untrusted input.* `bosun_lookout::dns::handle` (one datagram or TCP message) and
  `bosun_lookout::smtp::Session::feed` (bytes in arbitrary pieces) have property tests and the `lookout_dns` and
  `lookout_smtp` fuzz targets, which also assert the no-amplification and size bounds. The HTTP side is hyper's
  parser with a 32 KiB buffer limit; Lookout reads no more than the body cap.
- *TLS from files.* HTTPS can use a certificate and key from files the operator provides. They are read at
  start-up, so a renewed certificate needs a restart. The key file must be readable only by Lookout; the container
  runs as nonroot with a read-only root and no capabilities, and the image holds no secrets.
- *TLS from ACME* (`[acme]`, `crates/bosun-lookout/src/acme/`). Lookout gets the wildcard certificate for its zone
  from a CA the operator names, with an in-house RFC 8555 client. This adds the only outbound connections Lookout
  makes, a state directory, and a few seconds of one extra DNS answer. What follows is what it protects and how.
  - *Secrets.* The account key and the certificate key live in the state directory only: created `0700`, files
    `0600`, written to a temporary name and renamed, so a crash leaves the old file or the new one. They are never
    logged, never in an audit entry, and `Debug` of the key types prints nothing. The certificate key is generated
    fresh for every certificate (P-256), and is never the account key. The config holds no key and no secret. A
    stolen state directory lets the thief impersonate `*.<domain>` until the certificate expires and act as the
    account at the CA (deactivate the account at the CA to cut that off): treat the volume as a private key, and
    mount it nowhere else. Lookout has no vault by design (it shares nothing with the engine), so owner-only files
    in a volume it alone mounts are its secret store, as the client keys' hashes are for the API.
  - *Audit.* Every account and certificate change appends a JSON line to `<state_dir>/audit.log` (mode 0600; also
    logged under the `audit` target): `acme.account.key_created`, `acme.account.registered`,
    `acme.certificate.loaded`, `acme.certificate.issued` (names, serial, expiry, whether a renewal) and
    `acme.certificate.failed` (a cleaned, shortened reason). Lookout does not change its configuration while it runs,
    so a config change is a restart, and the log shows what was loaded. A certificate is persisted, then recorded,
    and only then served: if the audit log cannot be written the certificate is not used (and nothing is ordered
    when the account-key entry cannot be written).
  - *A hostile or compromised CA, or a network attacker between Lookout and the CA.* The CA's directory is
    operator-chosen and fetched over HTTPS against the Mozilla roots (plus a PEM the operator may add for a private
    CA); plain `http` is accepted only to a loopback address. Every URL the directory or an order names must pass
    the same rule, with no user information; redirects are never followed; responses are capped at 256 KiB;
    every request has a 30 second deadline and an issuance 5 minutes. The CA learns Lookout's public name and
    address, which it must anyway. A CA can issue a wrong certificate for the name (that is what a CA is): the
    client checks that the chain parses, names `*.<domain>`, has not expired and matches the key it generated,
    nothing more. Trust is chosen by choosing the directory.
  - *Mis-issuance by the zone's own answers.* The validation value is published at `_acme-challenge.<domain>` only
    while an order's challenge is pending, then removed (also on every failure and timeout). It is the SHA-256 of
    the token and the account key thumbprint, so it reveals nothing. The challenge token is checked to be
    base64url before use. Lookout orders only the one wildcard identifier, and refuses an authorization that is not
    for that wildcard.
  - *DNS amplification.* While a challenge is pending, a TXT query for exactly `_acme-challenge.<domain>` gets one
    extra 56-byte record (the TXT value). The factor stays under 3 for that single name, over UDP, for a few
    seconds, and the per-source limit and the TCP path apply as before. The `lookout_dns` fuzz target asserts the
    bound with a value set.
  - *Hammering the CA or failing open.* One task issues; after a failure it waits 5 minutes (configurable),
    doubling up to 6 hours; two attempts are never closer than the base wait, even when a certificate is due
    again at once. Until a certificate exists, TLS handshakes fail (HTTP, DNS, SMTP and the API are unaffected).
    A renewal that fails leaves the old certificate in use until it expires. The listener switches to a new
    certificate for new connections with no restart.
  - *A bad or stale state directory.* A stored certificate is used only if it passes the same checks as a new one;
    otherwise it is ignored and a new one ordered. The directory must be writable by Lookout alone; a looser
    existing directory is set back to `0700`.
  - *Tests.* A mock CA (`bosun_testbed::start_acme`) checks every request's JWS signature, nonce, `url` and
    `kid`/`jwk`, and the CSR's names, and validates DNS-01 by querying Lookout's DNS; tests cover issuance, reuse
    after a restart, renewal, nonce retry, a refused order, a failed validation, file modes, secrets absent from
    audit and trace-level logs, and the audit-failure case. The client was not run against a real CA yet.
- *A hostile DNS zone setup.* Lookout trusts its configuration. Delegating a zone to it (NS records and glue at the
  registrar) is the operator's job; pointing the zone at the wrong machine only loses interactions.
- *Not covered.* Lookout does not hide itself: a target that scans the internet can find the server and learn what a
  Lookout answers. It does not authenticate callbacks (see above). A host-level firewall or provider DDoS
  protection, not Lookout, is what handles a volumetric attack on its public ports.

## The OAST client (WP-59)

The scanner's client for Lookout (`bosun-oast`) sends the API key to a server the user chose, and reads what the
internet sent to that server.

- **The key goes only to the pinned address.** Every call passes `Gate::check`, so the server must be in scope, the
  stop switch and rate limit apply, and a name that resolves to an internal address is refused unless a rule allows
  it. The client takes no proxy and follows no redirect, so the key cannot be sent to another host. It is not in
  `Debug` output or in findings.
- **A poll answer is untrusted.** It is parsed into a typed struct, capped (500 interactions, 4 MiB, 255 characters
  per name), and used only to match a probe's tag. A callback proves that something looked up or fetched the name; a
  lone DNS lookup is reported as `firm`, not `certain`, because a resolver or filter on the way may have made it.
- **Probes are inert.** The payload is a URL to the user's own server. It can make the target contact that server
  (the point of the check), which also reveals the target's address to whoever runs it: use a server you operate.
- **The blind checks run commands on the target, by design.** `active-cmdi-oast` sends `curl` and `nslookup`
  commands to the OAST host and `active-sqli-oast` sends statements that call out (`xp_dirtree`, `UTL_HTTP`,
  `load_file`, `dblink_connect`); none of them reads, writes or deletes anything, but they do run if the target is
  vulnerable. `active-xxe-oast` adds an external entity that points at the OAST host and, above low strength, an XInclude, an external DTD and (for a JSON or form request) the request again as XML; each only makes the parser fetch a URL on the OAST host. They are in the default set
  only when the scan has an OAST session, like the SSRF check.
- **`active-jwt-jku-oast` sends a token with a foreign key-set URL.** Each token the request carries is sent again
  with `jku` (and above low strength `x5u`) set to the OAST host and its original signature kept, so no forged token
  could be accepted as valid; a server that fetches the URL calls out, and that is all it proves (`certain` on an
  HTTP callback). It is a request to the URL the token came from, through `Gate::check`, like the other probes.
- **`active-dns-rebinding-oast` sends the page under foreign `Host` names.** Once per target it sends three plain
  `GET`s of one request's path (no query, no body, so nothing it changes can be state): one as recorded, two with
  the `Host` of a fresh name on the OAST server, all to the target's own address through `Gate::check`. It reports
  only when all three answers are a 2xx of the same type with the same body of at least 64 bytes, so a redirect, an
  error, a 421 or 404 for unknown hosts, or a page that varies or echoes the host is never reported; the finding is
  `low` and `firm` (it shows the server has no Host check, not that anyone can reach it). The first name is also a
  probe: if the server connects to or looks up that name (it routes by the Host header), the callback is reported
  as `active-dns-rebinding-oast` too (`certain` on HTTP), and that is the only case where the OAST server adds
  certainty. Nothing is resolved from the scanner's side, and no rebinding domain is used.
- **SQL injection exploitation stops at proof (WP-83, owner's decision).** `active-sqli-fingerprint` confirms an
  injection and reads three values: the DBMS version, the current database name and the current user. It does not
  read tables, rows, credentials or files, and sends no `;`, `UNION`, comment, write, file or command. The one
  statement it ever sends after the original query is SQL Server's `WAITFOR DELAY '0:0:N'` (time technique, names
  the DBMS only): SQL Server has no delay inside an expression, and T-SQL takes a second statement without a `;`.
  `fingerprint::safe` lets through exactly that form, once, with N at most the 2-second probe delay and nothing
  after it, and refuses `WAITFOR TIME`, a longer delay or a delay combined with anything else; a test records what
  the testbed received and checks it. This is a property of the code and not a setting: every payload is built from a fixed list of
  expressions and checked against a deny list (`fingerprint::safe`) before it is sent, and a payload that fails
  the check is not sent. A test records every request the check makes against the testbed and looks for the
  forbidden words. Data extraction beyond this, a data dump or an OS shell, is out of scope for Bosun; adding any of
  it is a change to this model and needs the owner's decision again. The check is intrusive, which is a class of its
  own next to destructive: it saves nothing, but it sends up to a few hundred requests per insertion point (boolean
  blind reads a value one character at a time), makes the server sleep (time based) and makes the database raise
  errors (error based), which can fill its logs or trip an intrusion alarm. So it is off unless named
  (`bosun_active::OPT_IN` and `INTRUSIVE`); it needs each target confirmed in the scan request
  (`confirm_fingerprint`, `host:port`) and refuses any other, naming it with none confirmed is a 400; a schedule
  cannot carry it, so a person confirms every run; the start of the scan is audited (`scan.start`) with the
  confirmed targets. Every request goes through `Gate::check` as source `scanner`, so the scope, the kill switch and
  the per-host rate limit apply, and the check adds a pause of its own before each probe and counts against the
  request cap. The fingerprint (database and user names, version) is a finding's text: it is stored in the project
  like any finding. A page that merely echoes the payload is not taken for an
  answer (the value must not contain the expression's own text). `safe` folds every whitespace and control
  character (not only tab and newline) to one space before it looks for words, and matches `from`, `into` and `copy`
  as words, so another kind of blank cannot hide them. Before the techniques, stage 0 sends page comparisons only: a lone
  quote against a pair, `v-0`, `v+7-7` and `v+7`, and the value split with `||`, `+` or an adjacent literal; the
  payloads go through `safe` like all others and contain no read. Stage 0 never reports on its own, it only orders the
  probes that follow (and, when it or an error message names the DBMS, drops the other DBMSs' error and sleep probes), so
  the three reads happen only after a technique has proven the injection. Each insertion point has a request budget (40
  by default, `Options::fingerprint_budget`, 1 to 1000) that counts every request; spent before the proof, the check
  stops and records an inconclusive `info` note. It bounds the load a single parameter can cause while the check looks
  for an injection; the reads after a proof are bounded by their length limits instead.
  answer (the value, percent-decoded, must not repeat the expression's own text, even with its punctuation dropped:
  Juice Shop's error page quotes the URL that way). The scan API passes a DBMS hint, read from the technology
  fingerprints in the project's stored flows (no request is sent for it), only to reorder the probes: it adds no
  payload and removes no check.
- **Blind XSS stores data.** `active-xss-blind` saves markup that loads a script from the OAST host in whatever the
  application stores, and a reviewer's browser may load it later; it is on the destructive list, so it runs only
  when named. A callback proves something loaded the script source, not that it ran, so it is a `firm` finding.
  The stored markup stays in the application until someone removes it.
- **Tags are not secret.** The session token is the secret (120 bits); a tag only says which probe it was.
- **One session per project, shared.** `PUT /oast` sets the server (tester role, audited as `oast.set`; clearing is
  `oast.clear`) and the session starts on first use. Repeater, Intruder and scans all draw payloads from it, so a
  callback can be matched across tools, and anyone with the tester role can make payloads (`oast.payload` is audited).
  A payload makes the target contact a server the user chose: the same caution as for scan probes applies, and the
  server's API address must be in scope. Closing the project closes the session (the server is told, through the gate).
- **`{{oast}}` tokens are expanded only on send.** In Repeater, `{{oast}}`, `{{oast:http}}`, `{{oast:https}}` and
  `{{oast:email}}` become a host with a tag of its own; the request that was sent is what is stored, so the recorded
  flow shows the real host. In Intruder, an `oast` payload set is resolved before the attack starts from the
  session's zone; a preview shows a placeholder zone and never starts the session or contacts the server. Without an
  OAST server set, a request that uses a token is a 400 and nothing is sent.
- **Callbacks are untrusted internet data.** They are matched only by tag; the name, remote address and summary are
  capped, shown as text only (never as markup, in the Scans panel or on the flow), and stored in `oast_callbacks`
  (at most 20,000 kept). Anyone who learns a tag can forge a callback for that probe, so a callback proves that
  *something* contacted the server, not that the target did; the issue text says "something the target talks to" and a non-HTTP callback is only `firm`. Tags are not secret. A callback with
  no known probe is listed but sets no flow tag and raises no issue. Scan probes are listed but the scan reports its
  own finding, so no second issue is raised for them.
- **interactsh.** `bosun_oast::interactsh` registers a correlation id and a secret on a server in scope (through
  `Gate::check`, pinned address, no proxy, no redirect), and polls it; its answer is untrusted: base64, an RSA-sealed
  AES key and AES-CFB items, which are opened by a `Crypto` implementation and then parsed as capped JSON (500 items,
  1 MiB each). The `oast_interactsh` fuzz target covers `parse_poll`. The built-in `Crypto` (`rsa` 0.10, which has the constant-time private-key operations, for the RSA-OAEP-SHA256 unseal; `aes` 0.9 with
  hand-written CTR and CFB-128 modes checked against the NIST vectors; current servers use CTR) uses a fresh 2048-bit key pair per session, kept in memory
  only and never logged. A bad key or entry is skipped, not trusted.
- **The key lives in the vault.** A scan names a vault entry (kind `oast_key`); the engine opens it when the scan
  starts and never returns it. A queued scan keeps only the entry id and the server address in its sealed request.
  The audit entry for `scan.start` names the server and the entry id, not the key.

## Proxy modes: the reverse listener and the TLS key log (WP-78)

Two additions to the proxy (`crates/bosun-proxy`): a listener that sits in front of one upstream, and an optional file
of TLS secrets. Everything else in this document still applies to them.

**The reverse listener** (`proxy.reverse`, `--reverse-upstream`, or a `reverse` field on a listener added through
`/proxy/listeners`) is a new way in: its clients are not the tester's browser but whatever can reach the address.

- *Using it to reach other hosts.* The target is fixed when the listener is made. The request line, an absolute-form
  target, the `Host` header and a CONNECT never pick the destination: CONNECT gets 405 and the others are ignored in
  favour of the upstream. It is a relay to exactly one origin, not an open proxy. The upstream is parsed as a bare
  origin (http or https, a host, an optional port; no path, query or credentials), so a configuration cannot smuggle a
  path prefix or credentials in.
- *Who can reach it.* The same rule as every listener: loopback, or `allow_clients`. It cannot use `proxy.auth` (a
  reverse proxy's clients do not send `Proxy-Authorization`), so the allowlist is the control; validation refuses a
  non-loopback reverse listener without one. It cannot be combined with `invisible` (two different ideas of the
  target). Added or changed through the API it needs the admin role and writes `proxy.listener.add|update` audit
  entries that include the upstream and the Host setting; the config-file form is the operator's own setting.
- *Out of scope and the kill switch.* Every request goes through `Gate::check` (source `plugin`, so an automated
  source: never out of scope) before anything is sent: scope, the global stop switch, the rate limit and the
  protected-network check all apply, as for a Map Remote target. A refusal is a 403, is recorded as a flow with the
  reason, and nothing reaches the upstream. A private or loopback upstream needs a scope rule that allows it, exactly
  like a tool's request. Residual: the gate resolves the name once and the connection resolves it again (as for Map
  Remote), so a name that changes between the two is not pinned.
- *Host rewriting.* By default `Host` (and the HTTP/2 authority) is set to the upstream's own, so a client cannot make
  the upstream see a Host of its choosing through this listener; `rewrite_host = false` passes the client's value
  through and is a deliberate choice of the operator (it makes virtual-host routing on the upstream depend on client
  input).
- *TLS.* A ClientHello on a reverse listener is answered with a certificate for the requested name signed by the
  Bosun CA, as in transparent mode, so the CA's existing rules apply (name limits from `ca rotate --permit-domain`,
  the CA key's protection). The connection to an `https` upstream is separate, with `verify_upstream_tls` deciding
  whether its certificate is checked.
- *Looping.* An upstream that is one of Bosun's own listeners is refused by the loop guard like any proxy target.
- *Recording.* Traffic is recorded like any proxy traffic (the client's original `Host` stays in the stored request),
  and counts against the same connection limits, memory budget and body limits.

**The TLS key log file** (`proxy.tls_key_log_file`, `--tls-key-log`) writes `SSLKEYLOGFILE` lines for the TLS
connections the proxy terminates (browser to Bosun) and opens (Bosun to the target). It is the most sensitive file
Bosun can write: with a packet capture it decrypts every session it covers, credentials included.

- *Off by default, and only by the operator.* It is set in the config file or on the command line, and it is in
  `RESTART_ONLY`: no API call, UI setting or account of any role can switch it on or point it elsewhere.
- *The file.* Created with mode 0600 on Unix (an existing file keeps the mode it has, so create it somewhere private)
  and appended to; Bosun never reads it back, serves it, includes it in backups or exports, or copies it into a
  project. A file that cannot be opened stops start-up rather than silently logging nothing. A failed write is
  dropped: logging must not break the traffic.
- *Warnings.* The config comment, the CLI help, the docs page, a message on stderr at start-up and a log warning all
  say that the file exposes traffic secrets. The secrets themselves are never written to the log or the audit trail.
- *Scope of coverage.* By default the proxy's two TLS legs only. The API/UI listener's TLS and Lookout never log
  keys. The tools' engine is covered only by the second opt-in below. Keys for sessions made while the option was on stay valid for those sessions
  only; deleting the file is the clean-up.
- *Residual.* Anyone with read access to the file (including root, or a backup tool that copies the data directory
  if the file is placed there) can decrypt captures. Keep it outside the data directory and outside backups.

**The tool engine's key log** (`proxy.tls_key_log_tools`, `--tls-key-log-tools`) adds the TLS connections of
`bosun_http::Engine` (the Repeater, Intruder, the scanners, crawler, sequencer, session logins and the other tools that
share it) to the same file. It does not create a second secret file: there is one location, one set of permissions
and one clean-up.

- *Opt-in twice, by the operator only.* It does nothing without `tls_key_log_file` (start-up fails with a message if
  only the switch is set), it is off by default, and it is in `RESTART_ONLY`, so no API call, UI setting or role can
  turn it on. Enabling the proxy's key log does not enable it: existing setups keep logging only the proxy's legs.
- *What it adds to the risk.* The file then also decrypts what the tester sends from the tools: the credentials,
  tokens and payloads of requests the user wrote, which the proxy's two legs may never have seen. Start-up prints a
  second warning on stderr. The file's mode (0600 on Unix, never read back, served or exported) is unchanged.
- *Engine behaviour.* The engine's TLS configurations are cloned with the key log attached when it is built, so every
  connection from then on is covered; pooled connections are dropped at that point. Secrets are written by rustls's
  `KeyLog` interface only (one line per secret, a failed write is dropped); they are not part of any flow, evidence
  or audit record. Nothing about scope changes: requests still pass `Gate::check`.
- *Not covered.* Connections through the legacy OpenSSL path (`legacy_tls_hosts`, the optional `legacy-tls` build) and
  Chromium's own connections (the browser crawler, "Open browser" outside the proxy) are not logged by this option.
## Local capture plans (WP-78)

`bosun_proxy::capture`, `bosun capture print` and `GET /proxy/capture-plan` generate the firewall rules (Linux
nftables, macOS pf) or system proxy settings (Windows) that send this machine's own traffic to an invisible listener.

- **Text only.** Nothing runs a command, opens a firewall or needs root; the owner reads the plan and runs it. The API
  needs the viewer role, changes nothing and writes no audit entry because no state changes.
- **The output is shell text, so input is parsed, not pasted.** The listener must be a loopback address with a
  non-zero port; ports are `u16`, 1 to 16 distinct values, never the listener's own; the exempt user must match
  `^[A-Za-z_][A-Za-z0-9._-]{0,31}$` and the OS is one of three names. The text is built from the parsed values only. A
  regression test feeds `bosun; rm -rf /`, quotes, newlines and command substitutions to the planner and the API.
- **No loops.** The rules exempt the user Bosun runs as, so the proxy's own upstream connections are not captured and
  sent back to it, and they never touch loopback destinations. If Bosun runs as another user, or the exemption is
  edited out, traffic loops until the connection limit stops it.
- **Own table, one-command teardown.** Linux rules live in the table `inet bosun_capture` (`nft delete table`
  removes them); macOS rules live in the anchor `bosun_capture` (`pfctl -a bosun_capture -F all`). Neither survives a
  reboot. While active, all of the user's captured traffic passes through the proxy and is recorded, and the clients
  must trust the Bosun CA: do not leave it on, and mind that scope still decides what is sent on by tools.
- **Windows is an explicit proxy only.** Applications that ignore the system proxy are not captured, and none is
  exempt; transparent capture would need a WFP driver, which is not planned.
- **Not tested against a live firewall.** The generated rules need root (and macOS for pf); tests check the text.

## Guided device setup (WP-78)

The "Phone & emulator setup" panel (`web/src/pages/Devices.svelte`, logic in `web/src/lib/guidedsetup.ts`) adds no
listener. It reads `GET /proxy`, `GET /ca`, `GET /ca/qr` and `GET /flows` with the signed-in user's own role.
`GET /ca/qr` is read-only and holds a fixed text (`http://bosun/`), so it exposes nothing the CA page does not.

- **Commands are text.** Nothing is run on the device or the computer; the owner copies them. The only free input is
  the address the device uses for this computer, and it is accepted only as a host name or IP address
  (`validHost`, unit-tested with shell metacharacters), because it ends up inside copied shell commands. The port comes
  from the proxy's own address.
- **The CA download is the existing `http://bosun/` page**, answered by the proxy for clients already using it. It
  serves the public certificate only (never the key), is not recorded as a flow and needs no sign-in. The panel
  shows the fingerprint so the device's copy can be compared. Test: `crates/bosun-proxy/tests/proxy.rs`
  (`device_setup_fetches_the_ca_unrecorded_then_a_test_request_is_recorded`).
- **Reaching the proxy from a phone** means a non-loopback listener. The panel says to widen `allow_clients` and turn
  on proxy login rather than doing it; the open-proxy refusal and the scope gate are unchanged.
- **The check shows target content** (method, host, path of the first flow) as escaped text, as History does; no
  `{@html}`. It reads the flow list only and sends nothing.
- **A CA on a phone** has the risk the CA section already states (anything signed by it is trusted on that device);
  the steps tell the owner to limit it first and to remove it afterwards.

## The plugin host (WP-61)

`bosun-plugin` runs third-party code (WebAssembly modules) inside the engine process. A plugin is untrusted; the host
is what keeps it from doing more than the user allowed.

- **No ambient authority.** A plugin is a core WebAssembly module with no WASI: no files, clock, environment or
  sockets. It may import only the `bosun` host functions `log` and `http_request`, and only those its manifest
  declares; any other import (WASI, a made-up host function) stops it loading.
- **Capabilities are approved by the user.** A manifest that asks for a capability that was not approved does not
  load. Approval is the caller's decision and is not stored by the plugin.
- **The network goes through the scope gate.** `http_request` calls `Gate::check` with source `plugin` before the
  `Net` sender is reached, and the sender gets only the pinned address. Out-of-scope targets, the stop switch, the
  rate limit and the private-address rule all apply. Only `http` and `https` URLs are accepted. A fuzz target
  (`plugin_package`) panics if a plugin reaches the sender through an empty scope.
- **Resource caps.** Each call gets a fuel budget (a runaway loop is stopped), a linear-memory ceiling (also the
  initial size, so a module that starts large does not run), a table cap, one instance, a cap on the reply size, and
  caps on the number and size of its requests and on the size of the response it is given. A manifest may lower
  these, never raise them. Each call is a fresh instance, so nothing leaks between calls (which is also why there is
  no instance pool; a call costs 9 to 260 microseconds, measured in `docs/releases.md`). The linear memory of every
  call (initial and each growth) is also reserved from the process's shared memory budget (WP-05) before it is
  allocated and released when the call ends, so many concurrent plugin calls cannot take memory the proxy needs: a
  refused growth fails inside the plugin, a refused start fails the call.
- **Signed packages.** The Ed25519 signature covers a domain tag, the manifest and the module together, so a manifest
  cannot be swapped over a signed module. When signatures are required, an unsigned package does not load; a
  signature that is present must always verify, even when none is required. Keys are the user's choice.
- **Plugin output is untrusted.** It is parsed as JSON with a size cap and used as data. It is never executed, and
  anything it proposes (a request, a check) goes through the same gate and parsers as one the user wrote.
- **Installing and approving (in the engine).** Packages come only from `<data>/plugins` (one level, links not
  followed, size-capped); nothing is uploaded or fetched, so an API caller cannot put code on the server. Trusting
  keys, approving capabilities and reloading are admin-only and audited. By default signatures are required and no key
  is trusted, so nothing loads until an admin acts. An approval is stored with the SHA-256 of the manifest and module
  and counts only for those bytes; the API refuses an approval whose hash is not the one on disk, so what an admin
  saw is what they approved.
- **Not covered.** The interpreter is a dependency (`wasmi`): a sandbox escape in it would be a flaw in Bosun's
  boundary, so it is kept current and fuzzed at the package boundary. A plugin can still waste its fuel budget on
  every call, and can leak what it is given to a target the scope allows (the scope is the limit on that). The plugin
  log lines are written to Bosun's log, escaped and cut at 4 KiB.

### Hooks (WP-62)

What a hook returns is untrusted input, like anything else a plugin produces. The host parses it into the contract
types in `bosun-plugin-api` (unknown fields are refused), caps its size, and truncates every field that is stored (an
issue's title, detail and remediation; at most 16 findings a call). An issue from a plugin always has the rule
`plugin:<name>`, so a plugin cannot pose as a built-in rule or overwrite another rule's issues (the fingerprint
includes the rule). A hook that fails, traps or runs out of fuel is logged and skipped for that flow. Plugin text is
shown as text, never as HTML.

**Sending.** A plugin approved for `http` sends through the engine (`EngineNet`), not through a socket of its own.
The scope gate decides twice: when the plugin asks (it returns the pinned addresses) and again in the engine's send,
which also applies the stop switch, rate limits and the private-address rule. The engine builds the request itself:
it sets `Host` from the gated target, drops the plugin's `Host`, `Content-Length`, `Transfer-Encoding` and
`Connection` headers and any header with a control character, so a plugin cannot smuggle a second request or aim a
`Host` header at another site. The exchange is not recorded as a flow, has a total timeout and a response cap, and
runs on the scanner's own thread or a blocking thread, never on an async worker. A plugin's hooks are called with the
`http` capability only if an admin approved it for those exact bytes; the passive hook runs on every recorded flow, so
a plugin approved for `http` can send for each flow it reads (the scope and rate limits are the limit; the admin
approved that when approving `http`). `active_check` runs only when a person starts it on a flow.

**Routes.** The routes that run a hook for the UI (`/plugins/view`, `/plugins/edit`, `/plugins/action`, `/plugins/scan`,
`/plugins/panel`, and the Intruder preview and start when a set uses a plugin) take the caller's role like every other
route: viewer for a view or a panel, tester for an edit, an action, a scan or an attack. They name a plugin only by its
folder name and a hook only by the fixed names in the contract; a plugin that is not loaded, or does not list the hook,
or lists no such action or panel, is refused before anything runs. `message_edit` returns a message and the tool
decides whether to send it (the Repeater puts it in the editor; nothing goes out until the user sends). Payload hooks
only supply strings, which go through the same scope gate as any payload, and a request is limited to 20,000 plugin
calls. `plugins/scan` records issues, not flows, and each one names the plugin.

**Panels.** A plugin's HTML is untrusted, like a target's. It is returned as a string (cut at 256 KiB), and the UI
shows it only in an `iframe` with `sandbox=""` (no scripts, no forms, no popups, an opaque origin), which also
inherits the UI's content security policy, so inline style, remote loads and script do not run, and it cannot read the
UI's storage or call the API. It is never inserted into the UI's own document.

## Out of scope

- An attacker who already controls the machine, the data directory or the data key.
- Weaknesses of the targets themselves (finding those is the point).
- A CA installed system-wide by the user despite the warnings.
- *gRPC, Protobuf and GraphQL views and rules (WP-79).* The decoders (`bosun_codec::proto`, `bosun_codec::graphql`) read
  bytes from target traffic: protobuf nesting is capped at 24 levels, every output is capped by the caller's limit, a
  gRPC frame length that runs past the body is an error, and no step allocates from a length it has not checked. They
  are pure functions, with property tests and the `grpc_graphql` fuzz target. The GraphQL scanner is not a parser: it
  skips strings and comments and counts brackets, so a keyword inside a string never names an operation. A match rule
  with an operation name fires only when the body names that operation; it adds no new reach, since rules already
  rewrite any body. Decoded text is shown as text in the viewer, never as markup.
  The `.proto` schema is untrusted text too (it can be pasted from anywhere): `bosun_codec::schema` reads it with a size
  cap (256 KiB), caps on messages, fields and nesting, and no recursion without that cap; it never opens a file,
  follows an `import` or runs anything. `POST /decoder/apply` parses a schema only in memory, per request, off the
  async threads. Compressed gRPC messages are unpacked with the caller's output limit, like the Decoder's other
  decompressors, so a bomb is refused. `PUT /proto/schema` needs the tester role and is audited.
