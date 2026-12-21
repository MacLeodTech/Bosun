//! Lookout: Bosun's out-of-band interaction (OAST) server.
//!
//! A client registers a session and gets an unguessable token, which becomes a host name `<token>.<domain>`.
//! It puts that name in a payload; if the target resolves it, fetches it or mails it, Lookout records the
//! interaction under the token, and the client polls the interactions back over a small authenticated API.
//!
//! Lookout is a separate binary that runs on a different (usually public) machine from the engine. It shares no
//! code, files or credentials with the engine and has no access to project data: this crate depends on no other
//! Bosun crate, and holds everything in memory with expiry. See the "Lookout" section of `docs/threat-model.md`.

pub mod acme;
pub mod api;
pub mod config;
pub mod dns;
pub mod ratelimit;
pub mod server;
pub mod smtp;
pub mod store;
pub mod token;

pub use config::Config;
pub use server::{Lookout, start};

/// The `ring` crypto provider every Bosun TLS config is built on.
///
/// rustls 0.23.48 deprecated `ring::default_provider()` because it offers no post-quantum key
/// exchange. Bosun stays on `ring` (no `aws-lc` build dependency), so the deprecation is allowed
/// here, in one place, instead of at each call site.
#[allow(deprecated)]
#[must_use]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
