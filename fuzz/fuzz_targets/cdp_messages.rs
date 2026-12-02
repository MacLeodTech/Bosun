//! Messages from the browser, the DOM snapshot a page returns and the DOM XSS trace are untrusted: none may panic or hang.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(bosun_browser::cdp::Incoming::Event { params, .. }) = bosun_browser::cdp::parse_message(&text) {
        let _ = bosun_browser::cdp::paused_request(&params);
    }
    let _ = bosun_browser::engine::parse_snapshot(&text);
    // What the DOM XSS instrumentation reports (the page wrote it), and the URLs probes are built from.
    let _ = bosun_browser::domxss::parse_trace(&text, "bsn1x1");
    let _ = bosun_browser::domxss::query_names(&text);
    let _ = bosun_browser::domxss::probe_for(
        &text,
        &bosun_browser::domxss::Source::Query("q".into()),
        "v",
    );
    let _ = bosun_browser::transport::is_loopback_ws(&text);
});
