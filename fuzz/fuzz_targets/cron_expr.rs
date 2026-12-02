//! A schedule's cron expression is text a user typed into the API: parsing it must never panic, and when it parses,
//! the next run it finds must be a later minute boundary that itself matches (searching again from the minute before
//! finds the same time).
#![no_main]
use bosun_store::cron::Cron;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Ok(c) = Cron::parse(text) {
        for after in [0i64, 1_796_169_600_000, 4_000_000_000_000, -1] {
            if let Some(n) = c.next_after(after) {
                assert!(n > after && n % 60_000 == 0);
                assert_eq!(c.next_after(n - 60_000), Some(n));
            }
        }
        let _ = c.min_gap_secs(1_796_169_600_000, 8);
    }
});
