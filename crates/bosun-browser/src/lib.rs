//! Deckhand: crawling with a real browser, so links and forms that scripts build are found.
//!
//! The pieces, from the bottom:
//! - [`cdp`]: parsing and building Chrome DevTools Protocol messages (untrusted input, fuzzed).
//! - [`transport`]: the [`transport::Transport`] a CDP session talks over. A WebSocket one is here; the
//!   tests use an in-memory one, so the driver does not need a browser.
//! - [`engine`]: the [`engine::BrowserEngine`] trait other engines implement (WP-66), and the policy every
//!   request the browser makes is checked against.
//! - [`driver`]: the CDP implementation of the trait.
//! - [`pool`]: one browser started on demand, a page per task, stopped when idle.
//! - [`crawl`]: the crawler, generic over the engine.
//! - [`mock`]: an engine that serves a scripted site, for tests.
//!
//! Not here yet: starting the browser process (it needs WP-21's download and WP-01's clean environment).
//! [`driver::CdpEngine`] connects to a browser that is already listening.

pub mod cdp;
pub mod crawl;
pub mod driver;
pub mod engine;
pub mod mock;
pub mod pool;
pub mod transport;

pub use engine::{
    Browser, BrowserEngine, BrowserError, BrowserPage, FormSnapshot, GatePolicy, PageSnapshot, RequestPolicy,
};
