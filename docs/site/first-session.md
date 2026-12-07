# Your first session

This takes about ten minutes. You will start Bosun, capture some traffic from a site you are allowed to test, find it
in the history, replay one request and look at what the passive checks noticed. It assumes you have already
[installed Bosun](install.md).

> **Use a site you own or have permission to test.** A local test application, or a deliberately vulnerable practice
> site you run yourself, is ideal.

## 1. Start it and create your account

Run `bosun serve` (or start the container). The first run prints a link containing a one-time setup code. Open it,
which is on `http://127.0.0.1:8090/`, and create the admin account. The account is needed even on localhost. A second
factor can be turned on later in the account settings.

## 2. Create a project

Open **Projects** and create one. Without a project, what you capture is kept in memory only and is gone when Bosun
stops. A project is a single file in the data directory, so you can back it up, export it or share it.

## 3. Open a browser that is already set up

Use **Settings, Open browser**. It starts Chromium or Chrome with its own profile, already pointed at the proxy and
trusting Bosun's CA, so you install nothing and your everyday browser is not touched. If no browser is found, an admin
can download Chrome for Testing from the Browser row on the same page.

To capture a command-line tool or script, run it as `bosun run -- <command>`: only that process is routed through
Bosun. To use your own browser or a device instead, follow
[Configuring the proxy and installing the CA](proxy-and-ca.md).

## 4. Say what is in scope

Open **Target** and add the site as an include rule. Active tools send only to in-scope targets, so this is what stops a
stray click from attacking something else. The proxy still records everything it sees; scope limits what Bosun
*sends*, and it is the default filter for what Intercept holds.

Give the scope a name with the pencil on the scope chip in the header (for example the client and month), so the
right target is visible from every panel.

## 5. Browse, then read the history

Visit the site in the launched browser, log in, click around. Every request shows up in **HTTP history**. Select one
to see the request and response as raw text, headers, hex or a rendered view; compressed bodies are decoded for you.

Narrow the list with the search box, which understands a small query language:

```
host:example.com status:4xx -ext:png (login or "sign in")
```

Completion, recent queries and saved filters are described in [The query language](../query-language.md).

## 6. Replay a request in the Repeater

Right-click a request in the history and send it to **Repeater**. Change a parameter, a header or the body, and send
it again; Bosun sends the bytes you wrote. The response diff shows what changed between sends. The Repeater goes
through the scope check, so an out-of-scope host is refused.

## 7. Hold a request with Intercept

Turn on **Intercept** to stop requests (and, if you choose, responses) before they leave. You can edit one as raw text,
then forward or drop it. It is off at start and, by default, holds only in-scope traffic. Turn it off again when you
are done, or the browser will appear to hang.

## 8. See what the passive checks found

While you browse, passive checks read the traffic that passes and list what they notice (missing security headers,
cookies without flags, version strings that give away what is running) under **Issues**. Passive checks send nothing.
Active scanning only starts when you start it from **Scans**, or with `bosun scan`.

## 9. Check the installation

Run `bosun doctor`. It checks file permissions, keys, whether the CA is trusted where you expect, and what the engine is
exposed to, and tells you plainly if something is wider than it should be.

## What next

- Learn what each panel is for: [Tool tour](tools.md).
- Know Burp or ZAP already: [Migrating from Burp and ZAP](../migration.md).
- Put your own checks in: [Writing checks](writing-checks.md).
- Run it somewhere other than your own machine: [Containers](../containers.md) and
  [HTTPS for the web UI](../ui-tls.md).
