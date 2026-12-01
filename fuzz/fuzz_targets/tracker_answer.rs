//! A tracker's answer to a create-issue request is untrusted input: reading it must never panic, and a key or link it
//! yields must be safe to show and to put in an audit entry (no control characters, no spaces, http(s) only).
#![no_main]
use bosun_report::{Tracker, parse_created};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for t in [Tracker::Github, Tracker::Jira, Tracker::Linear] {
        for status in [200u16, 201, 403, 500] {
            match parse_created(t, "https://jira.example/", status, data) {
                Ok(c) => {
                    assert!(!c.key.is_empty() && !c.key.chars().any(char::is_control));
                    assert!(c.url.starts_with("http://") || c.url.starts_with("https://"));
                    assert!(!c.url.chars().any(|ch| ch.is_control() || ch.is_whitespace()));
                }
                Err(m) => assert!(!m.chars().any(char::is_control) && m.len() < 400),
            }
        }
    }
});
