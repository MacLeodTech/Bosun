//! The curl command parser ("paste a curl command") on arbitrary text: no panic, bounded output, and whatever comes
//! out is an absolute http(s) URL, a plain method token, and headers that cannot be split or smuggle a framing
//! header. A refused command yields no request.
#![no_main]
use bosun_import::{MAX_REQUESTS, NoteKind, parse_curl};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(parsed) = parse_curl(text) else { return };
    assert!(parsed.requests.len() <= MAX_REQUESTS);
    for d in &parsed.requests {
        assert!(d.url.starts_with("http://") || d.url.starts_with("https://"));
        assert!(!d.url.bytes().any(|b| b <= 0x20 || b == 0x7f));
        assert!(!d.method.is_empty() && d.method.len() <= 32 && d.method.bytes().all(|b| b.is_ascii_graphic()));
        assert!(d.body.len() <= 1 << 20);
        for (k, v) in &d.headers {
            assert!(!k.is_empty() && k.bytes().all(|b| b.is_ascii_graphic() && b != b':'));
            assert!(!v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f));
            let lower = k.to_ascii_lowercase();
            assert!(
                !matches!(
                    lower.as_str(),
                    "host" | "content-length" | "connection" | "transfer-encoding" | "keep-alive" | "te" | "upgrade"
                ) && !lower.starts_with("proxy-")
            );
        }
        // A request never carries a refusal: the whole command is rejected instead.
        assert!(d.notes.iter().all(|n| n.kind != NoteKind::Refused));
    }
    for r in &parsed.rejected {
        assert!(r.notes.iter().any(|n| n.kind == NoteKind::Refused));
    }
});
