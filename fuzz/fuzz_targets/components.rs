//! Fingerprinting reads headers, cookies, meta tags and script URLs of a response from the target, then compares
//! version and package strings with an advisory database: none of it may panic or hang, whatever the bytes.
#![no_main]
use bosun_checks::advisory::{AdvisoryDb, package_cmp};
use bosun_checks::components::{fingerprint, scan_flow};
use bosun_model::{FlowDetail, FlowSource, FlowSummary, Scheme};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let flow = FlowDetail {
        summary: FlowSummary {
            id: 1,
            source: FlowSource::Proxy,
            started_ms: 1,
            duration_ms: Some(1),
            ttfb_ms: None,
            scheme: Scheme::Https,
            host: "fuzz.test".into(),
            port: 443,
            method: "GET".into(),
            path: "/".into(),
            http_version: "HTTP/1.1".into(),
            status: Some(200),
            request_len: 10,
            response_len: Some(data.len() as i64),
            mime: None,
            in_scope: true,
            edited: false,
            error: None,
            tags: vec![],
            note: None,
        },
        request: b"GET / HTTP/1.1\r\nHost: fuzz.test\r\n\r\n".to_vec(),
        original_request: None,
        response: Some(data.to_vec()),
        original_response: None,
        response_truncated: false,
    };
    let _ = fingerprint(&flow);
    let _ = scan_flow(&flow, 1, AdvisoryDb::bundled());
    if let Ok(s) = std::str::from_utf8(data) {
        // Split in the middle, on a character boundary (the two bytes of "Ц" and "}" have none at half their length).
        if s.is_char_boundary(s.len() / 2) {
            let (a, b) = s.split_at(s.len() / 2);
            let _ = package_cmp(a, b);
        }
    }
});
