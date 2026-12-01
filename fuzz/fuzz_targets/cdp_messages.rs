//! Messages from the browser and the DOM snapshot a page returns are untrusted: none may panic or hang.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(bosun_browser::cdp::Incoming::Event { params, .. }) = bosun_browser::cdp::parse_message(&text) {
        let _ = bosun_browser::cdp::paused_request(&params);
    }
    let _ = bosun_browser::engine::parse_snapshot(&text);
    let _ = bosun_browser::transport::is_loopback_ws(&text);
});
