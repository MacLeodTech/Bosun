# What is Bosun

Bosun is a free intercepting proxy and web security testing toolkit, written in Rust. You point a browser at it and use a
web application as normal; Bosun records every request and response, and gives you the tools to inspect them, replay
them with changes, attack them with payload lists, scan them for known weaknesses and catch out-of-band callbacks. It
covers the ground Burp Suite Professional and OWASP ZAP cover for one tester, and it is built for homelabbers,
hobbyists and individual security testers. It is Apache-2.0 licensed and free for any use, paid client work included.

> **Only test what you are allowed to test.** Bosun sends attack traffic when you ask it to. Use it on systems you own
> or have written permission to test. Its scope rules help you keep to that; they do not replace the permission.

## The parts

- **The engine** is one program, `bosun`. It runs the proxy (by default on `127.0.0.1:8080`), the tools, the storage,
  and the API and web UI (by default on `127.0.0.1:8090`). Everything you do is a request to the engine's API.
- **Front ends** are the web UI, the desktop app and the CLI. They are all clients of the same authenticated API, so
  none of them can do something another cannot. See [The desktop apps and the CLI](desktop-and-cli.md).
- **A project** holds what you capture and set up: the recorded traffic, scope rules, Repeater tabs, findings and
  saved filters. It is a `<name>.bosun` file in the data directory. Until you create one, what you capture is kept in
  memory only.
- **The scope** is the list of include and exclude rules that says what you may touch. Active tools (Repeater,
  Intruder, the scanner, the crawler) send only to in-scope targets, and every one of those requests passes through
  the same check.
- **The CA** is a certificate authority made for your install. Bosun uses it to read HTTPS. The launched browser pins
  it, so you never have to install it anywhere; for a phone or another device, see
  [Configuring the proxy and installing the CA](proxy-and-ca.md).

## How a test usually goes

1. **Capture.** Browse the application through the proxy, with the browser Bosun launches or your own.
2. **Look.** Read the traffic in the history, and search it with the [query language](../query-language.md).
3. **Narrow.** Put the target in scope, so nothing else can be attacked by mistake.
4. **Probe by hand.** Send an interesting request to the Repeater, change it, send it again; use the Decoder and
   Comparer on what comes back.
5. **Automate.** Run Intruder over a parameter, crawl the site, or run the scanner and its checks.
6. **Report.** Review the Issues list, then export a report or push an issue to your tracker.

The [Tool tour](tools.md) says which panel does each of these, and [Your first session](first-session.md) walks
through them on a real site.

## Safe by default

- Everything listens on loopback until you say otherwise, and the proxy refuses to be an open proxy.
- The UI needs an account even on localhost, and defends against cross-site requests, DNS rebinding and hostile pages
  in the proxied browser.
- Content from a target is never rendered in the UI's own origin.
- The CA key is encrypted at rest, and anything that changes scope, rules, accounts or tokens is written to an audit
  log.
- The code contains no `unsafe` Rust.

The reasoning, and what Bosun does not protect against, is in the [threat model](../threat-model.md).

## Where to go next

- New here: [Install and quick start](install.md), then [Your first session](first-session.md).
- Coming from Burp or ZAP: [Migrating from Burp and ZAP](../migration.md) maps what you know to where it lives here.
- Running it for a team, a lab or CI: [Containers](../containers.md), [HTTPS for the web UI](../ui-tls.md) and
  [Scanning from CI](../ci.md).
- Extending it: [Writing checks](writing-checks.md) and the [API reference](../api-reference.md).
