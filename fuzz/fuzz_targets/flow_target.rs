//! A recorded request holds whatever a client or a page sent: turning it into a scan target must not panic.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    bosun_api::targets::fuzz_from_request_bytes(data);
});
