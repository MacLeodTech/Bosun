# Plugins (planned, not available)

> **Status: design only.** Bosun has no plugin host, no plugin SDK and no way to install or run a plugin today.
> Nothing on this page can be tried. It records what the project intends so that you can plan around it, and it will
> change as the work (WP-61 and WP-62 in the roadmap) is done. If you want to extend Bosun now, write a
> [check](writing-checks.md): passive checks over recorded traffic are the one extension point that exists.

## What is planned

- **A sandboxed host.** Plugins would be WebAssembly components run by an embedded runtime (wasmtime, with the
  component model and a WIT interface). Each plugin gets a fuel limit and a memory cap, and no file system and no
  network of its own.
- **Everything goes through the engine.** A plugin that needs to send a request asks the host to, and the host sends
  it through the scope gate like any other tool, so a plugin cannot reach out-of-scope hosts.
- **Capabilities the user approves.** A plugin declares what it needs in a manifest (for example "read recorded
  flows" or "add an issue"); the user approves the list before it is loaded.
- **Signed plugins and check feeds.** Plugins and shared check packs would be signed with the same release signing
  the project already uses for its own artifacts, with an option to require a valid signature.
- **Hooks.** Passive and active checks, message editors and views, payload generators and processors, context menu
  actions, and UI panels in a sandboxed iframe (under the same strict content security policy as the rest of the
  UI).
- **A Rust SDK first** for writing a plugin, with example plugins and tests for each hook; SDKs for other languages
  that compile to WebAssembly later.

## What is not decided

The WIT interface, the manifest format, how a plugin is installed and updated, and how plugins are shared are not
designed yet. Any detail not in the list above should be treated as unknown, not as a promise.

The [threat model](../threat-model.md) will cover the plugin boundary when the host is built; today it only notes
that later child processes, plugins among them, start from a clean environment.
