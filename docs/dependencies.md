# Dependency review (2026-12-03)

A look at whether each direct dependency is the right tool for its job. Checked: the workspace manifests, how each
crate is used, `cargo tree -d` (duplicate versions), and `cargo deny check` (advisories, licences, bans), which passes.
Not checked: download counts or release cadence beyond what `cargo info` shows, so a "keep" below means "no better
fit found and nothing wrong seen", not an audit of the crate's code.

## One change made

| Was | Now | Why |
| --- | --- | --- |
| `serde_yaml_ng` (in `bosun-import`, for OpenAPI YAML) | `serde-saphyr` | `serde_yaml_ng` is a fork of the archived `serde_yaml`. `bosun-checks` already used `serde-saphyr`, so the project read YAML with two libraries. One now. A test covers numeric keys (`200:`) and very deep documents. |

## Kept, with the reason

| Job | Crate | Note |
| --- | --- | --- |
| Async runtime, HTTP server and client | `tokio`, `hyper`, `hyper-util`, `axum`, `tower`, `http*` | The standard stack. `bosun-http` builds raw requests on `hyper` for exact bytes; that is the reason there are two ways to send HTTP (next row). |
| API clients (Lookout, trackers, OIDC) | `reqwest` | A second HTTP client, on purpose: scan traffic needs exact control and goes through `bosun-http`; integrations with other services do not. |
| TLS | `rustls` + `tokio-rustls` with `ring`, `webpki-roots` | No OpenSSL in the default build (enforced in `deny.toml`). `openssl` is only the opt-in `legacy-tls` feature, for targets that speak SSLv3 or TLS 1.0. |
| Certificates | `rcgen`, `x509-parser`, `p12-keystore` | `p12-keystore` is small and pure Rust; client certificates (PKCS#12) need it. I did not survey alternatives. |
| Signing | `ring` (Ed25519) | Used for advisory feeds and plugin packages. |
| At-rest encryption and passwords | `chacha20poly1305`, `argon2`, `hmac`, `sha2`, `subtle`, `rand` | RustCrypto. `ring` has ChaCha20-Poly1305 too, but not Argon2, and moving one cipher over would only add churn. |
| Hashes for the Decoder | `md-5`, `sha1` | Needed because the Decoder offers them. |
| Compression | `flate2`, `brotli`, `zstd` | `zstd` links the C library; `ruzstd` is pure Rust but decodes only, and the Decoder also encodes. |
| Storage | `rusqlite` (bundled SQLite) | Projects are single files; no better fit. |
| Parsing | `httparse`, `fluke-hpack`, `quick-xml`, `toml`, `serde-saphyr`, `regex` | `fluke-hpack` writes the HPACK of raw HTTP/2 frames (WP-40); `h2` keeps its HPACK private. |
| Web UI serving | `rust-embed`, `mime_guess`, `cookie` | Fine. |
| CLI | `clap`, `clap_complete`, `clap_mangen`, `rpassword`, `keyring` | Fine. |
| Plugins | `wasmi` | Chosen over `wasmtime` (much lighter; plugins run short hooks). Built with `portable-dispatch`. |
| Desktop | `tauri` | The updater plugin is added when WP-22 is done. |

## Duplicate versions, and where they come from

`cargo tree -d` shows two versions of many crates. None is a choice made here:

- `base64` 0.22, `rand` 0.8, `thiserror` 1 and part of the RustCrypto 0.10 generation come from `openidconnect` and
  `oauth2` (sign-in with an OpenID provider).
- `rsa` 0.9, `aes` 0.8 and `sha2` 0.10 are pinned in `bosun-oast` for the interactsh protocol (RSA-OAEP decryption,
  which `ring` does not offer). `rsa` has an open timing advisory (RUSTSEC-2023-0071, the Marvin attack on private-key
  operations), ignored in `deny.toml`. That ignore's reason said Bosun makes no private-key RSA operations, which is
  true of the OpenID path but not of `bosun-oast`: it decrypts with a private key it generated for the session. The
  reason in `deny.toml` is corrected. The exposure is small (the decrypt happens in the client against a Lookout
  server the user chose, and an attacker would need to time it), but it is not zero.
- `tungstenite` 0.29 comes from `axum`'s `ws` feature; the workspace's own `tokio-tungstenite` is 0.30.

## Worth revisiting later (no change now)

1. **`openidconnect`** pulls the oldest stack in the tree. Replacing it with a hand-written authorization-code flow
   plus a JWT library would remove four duplicates, but it is security-sensitive code and the current crate works.
   Revisit if it falls behind or its advisories grow.
2. **`rsa`**: move to 0.10 when it is stable, which would also drop the pinned older RustCrypto crates.
3. **`serde-saphyr` 3.0** is at release candidate; update when it is released.
