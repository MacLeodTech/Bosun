# Plugins

> **Status: the host exists, there are no hooks yet.** Bosun can find plugin packages, check their signatures, load
> them in a sandbox and let an admin approve what each may do (Settings, Plugins). Nothing calls a plugin yet: the
> hooks, the Rust SDK and example plugins (WP-62) are not built, so there is nothing useful to install today. To extend
> Bosun now, write a [check](writing-checks.md).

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

## Still planned
- **Hooks.** Passive and active checks, message editors and views, payload generators and processors, context menu
  actions, and UI panels in a sandboxed iframe (under the same strict content security policy as the rest of the
  UI).
- **A Rust SDK first** for writing a plugin, with example plugins and tests for each hook; SDKs for other languages
  that compile to WebAssembly later.

## What is not decided

How plugins are installed and updated from somewhere other than a folder, and how they are shared. The interface a
module implements is a small versioned JSON one (ABI 1, described in the `bosun-plugin` crate docs), not WIT, because
the interpreter Bosun uses runs plain modules. Anything not listed above is unknown, not a promise.

The [threat model](../threat-model.md) covers the plugin boundary ("The plugin host").
