//! Datagrams and TCP messages sent to Lookout's DNS listener by anyone on the internet. The reply must be built
//! without panicking, must never be larger than the query plus one small record (no amplification beyond the one ACME record), and the
//! observed name must be printable.
#![no_main]
use bosun_lookout::dns::{ChallengeSlot, HEADER_LEN, Zone, handle};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let zone = Zone {
        domain: "oast.test".into(),
        ipv4: Some([192, 0, 2, 1].into()),
        ipv6: Some([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1].into()),
        acme: ChallengeSlot::default(),
    };
    // A pending ACME value adds one TXT record of 56 bytes to an answer for `_acme-challenge.oast.test`.
    zone.acme.set("0123456789012345678901234567890123456789012");
    let h = handle(data, &zone);
    if let Some(reply) = &h.reply {
        assert!(reply.len() <= data.len().max(HEADER_LEN) + 28 + 40);
    }
    if let Some((name, _)) = h.observed {
        assert!(name.chars().all(|c| c.is_ascii_graphic() || c == '.') || name.is_empty());
        assert!(zone.contains(&name));
    }
});
