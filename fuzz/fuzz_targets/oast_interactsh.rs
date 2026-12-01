//! An interactsh server's poll answer is untrusted input (it is whatever the internet sent to the server, wrapped by
//! a server we do not control): reading it must never panic, keep at most 500 interactions, and every tag it yields
//! must be 13 letters and digits under our own correlation id.
#![no_main]
use bosun_oast::OastError;
use bosun_oast::interactsh::{Crypto, parse_poll};
use libfuzzer_sys::fuzz_target;

/// The cryptography replaced by a pass through, so the fuzzer reaches the JSON reading.
struct Plain;
impl Crypto for Plain {
    fn public_key_pem(&self) -> String {
        String::new()
    }
    fn open(&self, _key: &[u8], item: &[u8]) -> Result<Vec<u8>, OastError> {
        Ok(item.to_vec())
    }
}

const CID: &str = "c1234567890abcdefghi";

fuzz_target!(|data: &[u8]| {
    let mut seq = 0;
    if let Ok(hits) = parse_poll(data, CID, "oast.test", &Plain, &mut seq) {
        assert!(hits.len() <= 500);
        for h in hits {
            assert!(h.name.chars().count() <= 300 && h.remote.chars().count() <= 64);
            if let Some(t) = h.tag {
                assert!(t.len() == 13 && t.bytes().all(|b| b.is_ascii_alphanumeric()));
                assert!(h.name.starts_with(CID));
            }
        }
    }
});
