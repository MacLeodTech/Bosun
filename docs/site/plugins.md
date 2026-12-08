# Plugins

> **Status: plugins can extend the scanner and the main tools.** Bosun finds plugin packages, checks their
> signatures, loads them in a sandbox and lets an admin approve what each may do (Settings, Plugins). All seven hooks
> are used by the tools (the table below). To write one, see the [plugin SDK](plugin-sdk.md).

## What exists

- **A sandbox.** A plugin is a WebAssembly module run by an embedded interpreter. It has no file system, clock or
  network of its own, a fuel limit (a loop that does not end is stopped), a memory cap and a cap on what it can return.
- **The only things it can ask the host for** are to write a log line and to send an HTTP request, and only when its
  manifest asks for that and an admin approved it. A request goes through the scope gate like any other tool, so a
  plugin cannot reach out-of-scope hosts, and the stop switch stops it.
- **Packages.** A folder in `<data>/plugins/<name>/` with `manifest.json`, `plugin.wasm` and, when signed, `plugin.sig`
  (an Ed25519 signature over the manifest and module together). Nothing is downloaded or uploaded.
- **Trust.** By default signatures are required and no key is trusted, so no plugin loads until an admin adds a
  signing key under Settings, Plugins (or turns the requirement off, which is for plugins you wrote). A signature that
  is present must always verify.
- **Approval.** An admin ticks the capabilities to allow. The approval is for the exact files shown (their SHA-256):
  if either file changes, the plugin is unapproved until it is approved again. Every change is in the audit log.
- **From a terminal.** `bosun plugin list` shows what each package asks for and why one did not load;
  `bosun plugin trust --key <base64>` sets the signing keys (`--allow-unsigned` for plugins you wrote);
  `bosun plugin approve <name> --sha256 <hash from list> --capability log` approves (with no `--capability` it
  withdraws); `bosun plugin reload` reads the folder again. The three that change something need an admin.
- **Memory.** A call may hold at most 16 MiB of memory (a manifest may lower that, and `list --json` shows the limit in
  force), and that memory is counted against the same budget as buffered traffic, so plugins cannot starve the proxy.
  When the budget is spent the call fails and the hook is skipped for that flow.

## Writing a plugin

The [plugin SDK](plugin-sdk.md) page has the details: a Rust SDK (`sdk/rust`), the manifest, each hook's input and
output, building for WebAssembly, and four small example plugins (`sdk/examples`) that the engine's tests build and run.

## Hooks

Each hook takes and returns JSON; the types are in the `bosun-plugin-api` crate and re-exported by the SDK. Messages
are base64. Everything a plugin returns is untrusted: it is parsed strictly, size-capped and truncated where it
lands, and text is shown as text, never as HTML.

| Hook | What it does | Where it shows up |
|---|---|---|
| `passive_check` | Look at a recorded flow, report findings. They become issues with the rule `plugin:<name>`. | Every flow the passive scanner reads. |
| `payload_generate` | Produce payloads (it is told how many at most). | Intruder: payload source "From a plugin". |
| `payload_process` | Transform one payload. | Intruder: processing rule "Plugin". |
| `message_edit` | Rewrite a request before the user sends it. | Repeater: "Edit with a plugin…". The result goes back into the editor; nothing is sent until you press Send. |
| `message_view` | Show a message as text. | Flow viewer: a collapsible block under the messages. |
| `active_check` | Probe a target with requests of its own (needs the `http` capability), started by the user from a flow. Findings become issues named `plugin:<name>`. | History: right-click, "Scan with …". The menu says it sends requests. |
| `ui_panel` | Draw a page of static HTML. List the panels in the manifest (`"panels": [{"id": "headers", "title": "Response headers"}]`). | The Plugins tab, in a frame with no scripts; it follows the open request. |
| `context_action` | A menu entry on a flow. List the entries in the manifest (`"actions": [{"id": "count-headers", "label": "Count headers"}]`). | History: right-click, Plugins. |

Intruder asks the plugin for payloads, and runs each payload through `payload_process`, when the attack is previewed or
started, not while it runs; a plugin step is limited to 20,000 payloads in all, because each call runs the module
afresh.

A plugin that asks for `http` sends through the engine: each request is checked by the scope gate (scope, stop
switch, rate limits, private-address rule) twice, once when the plugin asks and once when the engine sends. It is
not recorded in the history, has a total time limit, and cannot set its own `Host`, `Content-Length`,
`Transfer-Encoding` or `Connection` headers. An active check only runs when a person starts it on a flow; the
passive hook and the other hooks never send anything the plugin chose unless it asked for `http` and was approved.

## Still planned

- Scripts in plugin panels, with a message channel to the plugin (today a panel is static markup).
- SDKs for other languages that compile to WebAssembly.

## What is not decided

How plugins are installed and updated from somewhere other than a folder, and how they are shared. The interface a
module implements is a small versioned JSON one (ABI 1, described in the `bosun-plugin` crate docs), not WIT, because
the interpreter Bosun uses runs plain modules. Anything not listed above is unknown, not a promise.

The [threat model](../threat-model.md) covers the plugin boundary ("The plugin host").
