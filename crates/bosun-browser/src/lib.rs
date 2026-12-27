//! Deckhand: crawling with a real browser, so links and forms that scripts build are found.
//!
//! The pieces, from the bottom:
//! - [`cdp`]: parsing and building Chrome DevTools Protocol messages (untrusted input, fuzzed).
//! - [`transport`]: the [`transport::Transport`] a CDP session talks over. A WebSocket one is here; the
//!   tests use an in-memory one, so the driver does not need a browser.
//! - [`engine`]: the [`engine::BrowserEngine`] trait other engines implement (WP-66), and the policy every
//!   request the browser makes is checked against.
//! - [`driver`]: the CDP implementation of the trait.
//! - [`domxss`]: DOM XSS by wrapping the page's sinks and putting canaries in its sources.
//! - [`desync`]: client-side desync, by watching which connection answers what.
//! - [`login`]: typing credentials into a login form and recording the requests it sends (WP-56).
//! - [`pool`]: one browser started on demand, a page per task, stopped when idle.
//! - [`crawl`]: the crawler, generic over the engine.
//! - [`mock`]: an engine that serves a scripted site, for tests.
//!
//! - [`launch`]: starting the browser process with the gate's approved addresses as its only name resolution.
//!
//! Not here yet: finding the browser in WP-21's download (it needs a `zip` dependency and a hash source).
//! [`launch::ProcessEngine`] starts any Chromium-family binary it is given; [`driver::CdpEngine`] connects to a
//! browser that is already listening.

pub mod cdp;
pub mod clicks;
pub mod crawl;
pub mod desync;
pub mod domxss;
pub mod driver;
pub mod engine;
pub mod launch;
pub mod login;
pub mod mock;
pub mod observe;
pub mod pool;
pub mod transport;

pub use engine::{
    Browser, BrowserEngine, BrowserError, BrowserPage, FormSnapshot, GatePolicy, PageSnapshot, RequestPolicy,
};
