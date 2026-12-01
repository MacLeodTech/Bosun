//! What a hostile mail client sends to Lookout's SMTP listener, fed in arbitrary pieces. Nothing may panic,
//! buffers stay bounded, and a recorded message never exceeds the size limit. The first byte picks the limit and
//! the chunk size.
#![no_main]
use bosun_lookout::smtp::{MAX_LINE, Session};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [limit, chunk, rest @ ..] = data else { return };
    let limit = usize::from(*limit) * 8 + 64;
    let mut s = Session::new("oast.test", limit);
    for piece in rest.chunks(usize::from(*chunk) + 1) {
        let f = s.feed(piece);
        for m in &f.mails {
            assert!(m.data.len() <= limit);
            assert!(m.rcpt_to.len() <= 100);
        }
        // A reply is only ever a handful of short lines per input line.
        assert!(f.reply.len() <= piece.len() * 64 + 256 + MAX_LINE);
    }
});
