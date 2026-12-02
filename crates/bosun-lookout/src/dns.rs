//! A minimal authoritative DNS responder for the zone Lookout serves.
//!
//! [`handle`] is the parser of untrusted input (fuzzed): it takes one datagram and returns the reply and what was
//! asked. It never recurses, never follows compression pointers (a query's single question has no use for them),
//! never allocates in proportion to anything but the datagram, and never answers with more than the query plus one
//! small record, so it is not an amplifier.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

pub const HEADER_LEN: usize = 12;
/// Largest message accepted over UDP or TCP. Real queries are far smaller.
pub const MAX_MESSAGE: usize = 1232;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;

const RCODE_FORMERR: u8 = 1;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

/// The label ACME validation looks under, with its dot: the name is `_acme-challenge.<domain>`.
pub const ACME_LABEL: &str = "_acme-challenge.";

/// TTL of the answers. Short, so a resolver asks again and Lookout sees the repeat.
const TTL: u32 = 1;

/// The one TXT value the zone serves at `_acme-challenge.<domain>` while a certificate order is being validated
/// (ACME DNS-01, see [`crate::acme`]). Empty the rest of the time. Clones share the value.
#[derive(Debug, Clone, Default)]
pub struct ChallengeSlot(Arc<Mutex<Option<String>>>);

impl ChallengeSlot {
    pub fn set(&self, value: &str) {
        if let Ok(mut g) = self.0.lock() {
            *g = Some(value.to_owned());
        }
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.0.lock() {
            *g = None;
        }
    }

    pub fn get(&self) -> Option<String> {
        self.0.lock().ok().and_then(|g| g.clone())
    }
}

/// What the zone answers with.
#[derive(Debug, Clone)]
pub struct Zone {
    /// Lowercase, no trailing dot.
    pub domain: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// The pending ACME DNS-01 value, if any.
    pub acme: ChallengeSlot,
}

impl Zone {
    pub fn contains(&self, name: &str) -> bool {
        name == self.domain
            || name
                .strip_suffix(self.domain.as_str())
                .is_some_and(|p| p.ends_with('.'))
    }
}

/// A parsed query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    /// Recursion Desired bit, echoed.
    pub rd: bool,
    pub opcode: u8,
    /// Lowercase, no trailing dot. Non-printable and non-ASCII bytes are shown as `?`.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// End of the question in the datagram (the reply echoes `buf[HEADER_LEN..question_end]`).
    pub question_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Not a query at all (a response, or too short to have an id): say nothing.
    Ignore,
    /// A query we cannot make sense of: FORMERR with this id.
    Format { id: u16 },
}

/// Parse the header and the one question of a query.
pub fn parse_query(buf: &[u8]) -> Result<Query, ParseError> {
    if buf.len() < HEADER_LEN || buf.len() > MAX_MESSAGE {
        return Err(ParseError::Ignore);
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 != 0 {
        // A response sent to us: answering it would let two servers talk to each other forever.
        return Err(ParseError::Ignore);
    }
    let fmt = ParseError::Format { id };
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    if qd != 1 {
        return Err(fmt);
    }
    let mut pos = HEADER_LEN;
    let mut name = String::new();
    let mut wire_len = 1; // the root label
    loop {
        let len = usize::from(*buf.get(pos).ok_or(fmt)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            // 0b11......: a compression pointer; 0b01 and 0b10: reserved. None belong in a question.
            return Err(fmt);
        }
        wire_len += len + 1;
        if wire_len > 255 {
            return Err(fmt);
        }
        let label = buf.get(pos..pos + len).ok_or(fmt)?;
        pos += len;
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|&b| match b.to_ascii_lowercase() {
            c @ (b'!'..=b'~') => char::from(c),
            _ => '?',
        }));
    }
    let tail = buf.get(pos..pos + 4).ok_or(fmt)?;
    Ok(Query {
        id,
        rd: flags & 0x0100 != 0,
        opcode: ((flags >> 11) & 0xF) as u8,
        name,
        qtype: u16::from_be_bytes([tail[0], tail[1]]),
        qclass: u16::from_be_bytes([tail[2], tail[3]]),
        question_end: pos + 4,
    })
}

pub fn type_name(t: u16) -> String {
    match t {
        TYPE_A => "A".into(),
        TYPE_NS => "NS".into(),
        TYPE_CNAME => "CNAME".into(),
        TYPE_SOA => "SOA".into(),
        TYPE_MX => "MX".into(),
        TYPE_TXT => "TXT".into(),
        TYPE_AAAA => "AAAA".into(),
        TYPE_ANY => "ANY".into(),
        other => format!("TYPE{other}"),
    }
}

/// The result of handling one datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handled {
    /// What to send back; `None` to stay silent.
    pub reply: Option<Vec<u8>>,
    /// The question, when it was well formed and in the zone: the listener looks for a token in it.
    pub observed: Option<(String, u16)>,
}

fn header(id: u16, rd: bool, opcode: u8, aa: bool, rcode: u8, an: u16) -> [u8; HEADER_LEN] {
    let flags: u16 =
        0x8000 | (u16::from(opcode) << 11) | (u16::from(aa) << 10) | (u16::from(rd) << 8) | u16::from(rcode);
    let mut h = [0u8; HEADER_LEN];
    h[0..2].copy_from_slice(&id.to_be_bytes());
    h[2..4].copy_from_slice(&flags.to_be_bytes());
    h[4..6].copy_from_slice(&1u16.to_be_bytes());
    h[6..8].copy_from_slice(&an.to_be_bytes());
    h
}

/// Handle one DNS message (a UDP datagram, or one TCP message without its length prefix).
pub fn handle(buf: &[u8], zone: &Zone) -> Handled {
    let none = |reply| Handled {
        reply,
        observed: None,
    };
    let q = match parse_query(buf) {
        Ok(q) => q,
        Err(ParseError::Ignore) => return none(None),
        Err(ParseError::Format { id }) => {
            let mut h = header(id, false, 0, false, RCODE_FORMERR, 0);
            h[4..6].copy_from_slice(&0u16.to_be_bytes());
            return none(Some(h.to_vec()));
        }
    };
    let question = &buf[HEADER_LEN..q.question_end];
    let reply_with = |rcode: u8, aa: bool, answer: Option<(u16, Vec<u8>)>| {
        let mut out = header(q.id, q.rd, q.opcode, aa, rcode, u16::from(answer.is_some())).to_vec();
        out.extend_from_slice(question);
        if let Some((rtype, rdata)) = answer {
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&TTL.to_be_bytes());
            out.extend_from_slice(&u16::try_from(rdata.len()).unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        out
    };
    if q.opcode != 0 {
        return none(Some(reply_with(RCODE_NOTIMP, false, None)));
    }
    if !zone.contains(&q.name) || q.qclass != CLASS_IN && q.qclass != 255 {
        // Not recursive and not open: names outside the zone are not ours to answer.
        return none(Some(reply_with(RCODE_REFUSED, false, None)));
    }
    let answer = match q.qtype {
        TYPE_A | TYPE_ANY => zone.ipv4.map(|ip| (TYPE_A, ip.octets().to_vec())),
        TYPE_AAAA => zone.ipv6.map(|ip| (TYPE_AAAA, ip.octets().to_vec())),
        // The ACME validation value, at that one name and only while an order is pending. It is a single
        // character-string of at most 255 bytes (43 for a SHA-256 digest), so the reply stays one small record.
        TYPE_TXT if q.name.strip_prefix(ACME_LABEL).is_some_and(|d| d == zone.domain) => {
            zone.acme.get().and_then(|v| {
                let len = u8::try_from(v.len()).ok()?;
                let mut rdata = vec![len];
                rdata.extend_from_slice(v.as_bytes());
                Some((TYPE_TXT, rdata))
            })
        }
        _ => None,
    };
    Handled {
        reply: Some(reply_with(0, true, answer)),
        observed: Some((q.name, q.qtype)),
    }
}

/// Build a query for tests and the test client.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0; 6]);
    for l in name.split('.').filter(|l| !l.is_empty()) {
        out.push(u8::try_from(l.len()).unwrap_or(63).min(63));
        out.extend_from_slice(&l.as_bytes()[..l.len().min(63)]);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn zone() -> Zone {
        Zone {
            domain: "oast.test".into(),
            ipv4: Some(Ipv4Addr::new(192, 0, 2, 7)),
            ipv6: None,
            acme: ChallengeSlot::default(),
        }
    }

    #[test]
    fn answers_a_in_the_zone() {
        let h = handle(&build_query(7, "Abc.OAST.test", TYPE_A), &zone());
        let r = h.reply.unwrap();
        assert_eq!(&r[0..2], &[0, 7]);
        assert_eq!(r[2] & 0x80, 0x80, "QR");
        assert_eq!(r[2] & 0x04, 0x04, "AA");
        assert_eq!(r[3] & 0x0F, 0, "NOERROR");
        assert_eq!(&r[6..8], &[0, 1], "one answer");
        assert_eq!(&r[r.len() - 4..], &[192, 0, 2, 7]);
        assert_eq!(h.observed, Some(("abc.oast.test".into(), TYPE_A)));
    }

    #[test]
    fn other_types_get_an_empty_answer_but_are_observed() {
        let h = handle(&build_query(1, "x.oast.test", TYPE_TXT), &zone());
        let r = h.reply.unwrap();
        assert_eq!(&r[6..8], &[0, 0]);
        assert_eq!(r[3] & 0x0F, 0);
        assert_eq!(h.observed, Some(("x.oast.test".into(), TYPE_TXT)));
        // AAAA with no IPv6 configured: empty, not an error.
        assert_eq!(
            &handle(&build_query(1, "x.oast.test", TYPE_AAAA), &zone())
                .reply
                .unwrap()[6..8],
            &[0, 0]
        );
    }

    #[test]
    fn outside_the_zone_is_refused_and_not_observed() {
        for n in ["example.com", "notoast.test", "oast.test.evil.com"] {
            let h = handle(&build_query(1, n, TYPE_A), &zone());
            assert_eq!(h.reply.unwrap()[3] & 0x0F, RCODE_REFUSED, "{n}");
            assert_eq!(h.observed, None);
        }
        assert!(
            handle(&build_query(1, "oast.test", TYPE_A), &zone())
                .observed
                .is_some()
        );
    }

    #[test]
    fn responses_and_junk_get_no_answer() {
        let mut q = build_query(1, "a.oast.test", TYPE_A);
        q[2] |= 0x80;
        assert_eq!(handle(&q, &zone()).reply, None);
        assert_eq!(handle(&[], &zone()).reply, None);
        assert_eq!(handle(&[1, 2, 3], &zone()).reply, None);
    }

    #[test]
    fn compression_pointers_and_truncation_are_format_errors() {
        let mut q = build_query(9, "a.oast.test", TYPE_A);
        q[HEADER_LEN] = 0xC0;
        let r = handle(&q, &zone()).reply.unwrap();
        assert_eq!(r[3] & 0x0F, RCODE_FORMERR);
        assert_eq!(&r[0..2], &[0, 9]);
        let q = build_query(9, "a.oast.test", TYPE_A);
        let r = handle(&q[..q.len() - 3], &zone()).reply.unwrap();
        assert_eq!(r[3] & 0x0F, RCODE_FORMERR);
        // Two questions.
        let mut q = build_query(9, "a.oast.test", TYPE_A);
        q[5] = 2;
        assert_eq!(handle(&q, &zone()).reply.unwrap()[3] & 0x0F, RCODE_FORMERR);
    }

    #[test]
    fn overlong_names_are_format_errors() {
        let mut q = build_query(1, "a", TYPE_A)[..HEADER_LEN].to_vec();
        for _ in 0..5 {
            q.push(63);
            q.extend_from_slice(&[b'a'; 63]);
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert_eq!(handle(&q, &zone()).reply.unwrap()[3] & 0x0F, RCODE_FORMERR);
    }

    #[test]
    fn non_query_opcodes_are_not_implemented() {
        let mut q = build_query(1, "a.oast.test", TYPE_A);
        q[2] |= 4 << 3; // opcode 4 (NOTIFY)
        let h = handle(&q, &zone());
        assert_eq!(h.reply.unwrap()[3] & 0x0F, RCODE_NOTIMP);
        assert_eq!(h.observed, None);
    }

    #[test]
    fn hostile_bytes_in_labels_are_made_printable() {
        let mut q = build_query(1, "a.oast.test", TYPE_A);
        q[HEADER_LEN + 1] = 0xFF;
        let h = handle(&q, &zone());
        assert_eq!(h.observed.unwrap().0, "?.oast.test");
    }

    #[test]
    fn serves_the_acme_value_only_at_its_name_and_only_while_set() {
        let z = zone();
        let q = build_query(3, "_acme-challenge.oast.test", TYPE_TXT);
        assert_eq!(&handle(&q, &z).reply.unwrap()[6..8], &[0, 0], "nothing pending");
        z.acme.set("abc");
        let r = handle(&q, &z).reply.unwrap();
        assert_eq!(&r[6..8], &[0, 1]);
        assert_eq!(&r[r.len() - 4..], &[3, b'a', b'b', b'c']);
        // Other names, other types and other zones get nothing.
        for (n, t) in [
            ("x._acme-challenge.oast.test", TYPE_TXT),
            ("_acme-challenge.oast.test", TYPE_AAAA),
            ("oast.test", TYPE_TXT),
        ] {
            assert_eq!(
                &handle(&build_query(3, n, t), &z).reply.unwrap()[6..8],
                &[0, 0],
                "{n}"
            );
        }
        let h = handle(&build_query(3, "_acme-challenge.example.com", TYPE_TXT), &z);
        assert_eq!(h.reply.unwrap()[3] & 0x0F, RCODE_REFUSED);
        z.acme.clear();
        assert_eq!(&handle(&q, &z).reply.unwrap()[6..8], &[0, 0], "cleared");
    }

    #[test]
    fn the_acme_answer_stays_small() {
        let z = zone();
        z.acme.set(&"x".repeat(43));
        let q = build_query(1, "_acme-challenge.oast.test", TYPE_TXT);
        let r = handle(&q, &z).reply.unwrap();
        // The query plus one record: 2 (pointer) + 10 (type, class, ttl, length) + 1 + 43.
        assert_eq!(r.len(), q.len() + 56);
    }

    proptest! {
        #[test]
        fn never_panics_and_never_amplifies(data in proptest::collection::vec(any::<u8>(), 0..400)) {
            let h = handle(&data, &zone());
            if let Some(r) = h.reply {
                // An answer is the question plus at most one 16-byte record, in a 12-byte header.
                prop_assert!(r.len() <= data.len().max(HEADER_LEN) + 16);
            }
        }

        #[test]
        fn well_formed_queries_are_answered(labels in proptest::collection::vec("[a-z0-9-]{1,20}", 1..5)) {
            let name = format!("{}.oast.test", labels.join("."));
            let h = handle(&build_query(5, &name, TYPE_A), &zone());
            prop_assert_eq!(h.observed.map(|o| o.0), Some(name));
        }
    }
}
