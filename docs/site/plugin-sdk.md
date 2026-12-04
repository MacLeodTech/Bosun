# Plugin SDK

A plugin is a WebAssembly module plus a manifest, in a folder under `<data>/plugins/<name>/`. This page is for people
who write one. How plugins are trusted and approved is on the [plugins](plugins.md) page.

## Set up

The SDK is the `bosun-plugin-sdk` crate in `sdk/rust` (it is not on crates.io). It is outside the main workspace on
purpose: the glue that lets the host call a module needs `unsafe`, which Bosun's own crates forbid. A plugin is a
`cdylib` built for `wasm32-unknown-unknown`:

```sh
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
```

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
bosun-plugin-sdk = { path = "path/to/bosun/sdk/rust" }
```

```rust
use bosun_plugin_sdk::api::{PassiveInput, PassiveOutput};
use bosun_plugin_sdk::{export_plugin, Hooks};

struct Mine;
impl Hooks for Mine {
    fn passive_check(&self, input: PassiveInput) -> Result<PassiveOutput, String> {
        Ok(PassiveOutput::default())
    }
}
export_plugin!(Mine);
```

Each call runs on a fresh instance, so a plugin keeps no state between calls. Return `Err(message)` to report a
failure of that call; nothing else is affected.

## The manifest

`manifest.json`, next to `plugin.wasm` (and `plugin.sig` when signed):

```json
{
  "name": "message-tools",
  "version": "1.0.0",
  "abi": 1,
  "hooks": ["message_edit", "message_view", "context_action", "ui_panel"],
  "capabilities": [],
  "actions": [{ "id": "count-headers", "label": "Count the response headers" }],
  "panels": [{ "id": "headers", "title": "Response headers" }]
}
```

- `name`: the folder's name, 1 to 64 characters of lower-case letters, digits, `-` and `_`.
- `abi`: 1.
- `hooks`: the hooks the module implements. The host calls only those.
- `capabilities`: `http` (send requests through the scope gate) and `log` (write a log line). Nothing is allowed
  until an admin approves it for this exact package.
- `actions` (at most 16) and `panels` (at most 8): what the menu and the Plugins tab show, for `context_action` and
  `ui_panel`.
- `limits`: optional, lower limits than the host's.

## Limits

Per call: 20 million units of fuel (a loop that does not end is stopped), 16 MiB of memory, 1 MiB of output, at most 8
HTTP calls of 256 KiB (request) and 1 MiB (response) each. Everything a plugin returns is untrusted: it is parsed
strictly (an unknown field is an error), size-capped, and truncated where it lands.

## Hooks

The types are in `bosun-plugin-api` (re-exported as `bosun_plugin_sdk::api`). Messages and bodies are base64.

| Hook | Input | Output |
|---|---|---|
| `passive_check` | `{flow}` | `{findings: [{key, title, severity, confidence, detail, remediation, cwe}]}` |
| `active_check` | `{flow}` | the same findings; the plugin sends its own requests with `http_request` |
| `payload_generate` | `{limit}` | `{payloads: [string]}` |
| `payload_process` | `{payload}` | `{payload}` |
| `message_edit` | `{direction, message}` | `{message}` (base64) or `null` for no change |
| `message_view` | `{direction, message}` | `{title, text}`; `title: null` shows nothing |
| `context_action` | `{action, flow}` | `{message}` shown to the user as text |
| `ui_panel` | `{panel, flow}` (the flow may be `null`) | `{html}` |

A `flow` is `{id, scheme, host, port, method, path, status, request, response}` with the raw request and response as
base64. Findings with the same `key` at one origin are one issue seen again.

## Sending requests

With the `http` capability, `bosun_plugin_sdk::http_request(&HttpRequest {..})` sends a request and returns the status,
headers and body. It is refused when the host is out of scope, the stop switch is on, or a limit is reached; the
error is what you get back. Do not assume a probe was sent. The engine sets `Host`, `Content-Length`,
`Transfer-Encoding` and `Connection` itself.

## Panels

`ui_panel` returns a page of static HTML. It is shown in a frame with no scripts, no network and no access to Bosun,
under the UI's own content security policy: `<script>`, inline `style`, and remote images and links do not work. Use
plain markup and escape everything that came from a target (`sdk/examples/message-tools` shows how). Output is cut
off at 256 KiB.

## Testing

`sdk/examples` is a workspace of small plugins, one per group of hooks. `crates/bosun-plugin/tests/examples.rs` builds
them and calls each hook through the real host, with a gate and a fake network, and `crates/bosun-api/tests/plugin_hooks.rs`
runs them in a running engine. Both need the `wasm32-unknown-unknown` target (they skip without it, and fail when `CI`
is set). Copy one as a start.
