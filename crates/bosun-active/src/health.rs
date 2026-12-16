//! Host health: how a host is holding up under the scan, and what to do about it.
//!
//! A scan that sends many requests at once can overload a target or run into its rate limit. The answers then say
//! nothing about the application: a `429` is not "the input made no difference". So the scan
//!
//! - keeps a short window of recent outcomes per host and judges the host overloaded when a quarter of them are bad
//!   (`429`, `503`/`502`/`504` and no answer at all);
//! - lowers the number of requests it keeps in flight to that host when it is (halving, and creeping back up by one
//!   after a long run of good answers), and honours `Retry-After`;
//! - does not hand a throttled answer to a check: the request is repeated after a wait, and when it is still
//!   throttled after a few tries the request gives no answer and its unit is marked, so the scan runs the unit
//!   again at the end, slowly, and says which units it could not verify.
//!
//! A `503` or `502` on its own is an answer like any other (an application can fail on purpose); it counts as
//! throttling only with a `Retry-After`, or when the host is overloaded by the pattern of its recent answers.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::Control;

/// Recent outcomes kept per host.
const WINDOW: usize = 32;
/// Outcomes needed before the host can be judged overloaded by the pattern.
const MIN_SAMPLES: usize = 8;
/// The share of bad outcomes at which the host is overloaded.
const OVERLOAD_RATIO: f64 = 0.25;
/// Good answers in a row before the host gets one more request in flight.
const RECOVER_AFTER: u32 = 40;
/// The longest a host is held off by one answer, whatever it asked for.
const MAX_HOLD: Duration = Duration::from_secs(30);
/// A cut in the limit is not repeated within this time (a burst of answers is one event).
const CUT_GAP: Duration = Duration::from_secs(1);
/// How often one request is repeated after a throttled answer before it gives up.
pub(crate) const MAX_RETRIES: u32 = 4;
/// The pause before the units that could not be verified are run again.
pub(crate) const COOL_DOWN: Duration = Duration::from_secs(3);

tokio::task_local! {
    /// Set when a request of this unit gave up because the host throttled it.
    pub(crate) static UNIT: Arc<AtomicBool>;
    /// Present while a unit is being run a second time.
    pub(crate) static RETRYING: ();
}

/// Mark the running unit as not verified.
pub(crate) fn mark_unit() {
    let _ = UNIT.try_with(|u| u.store(true, Ordering::SeqCst));
}

/// Whether the running unit has been marked as not verified.
pub(crate) fn unit_marked() -> bool {
    UNIT.try_with(|u| u.load(Ordering::SeqCst)).unwrap_or(false)
}

/// Whether the running unit is one being run again.
pub(crate) fn retrying() -> bool {
    RETRYING.try_with(|()| ()).is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Good,
    /// `429`, or `503` with `Retry-After`: the host says "slow down".
    Throttled,
    /// `502`, `503`, `504`: overload, or the application failing on purpose.
    Gateway,
    /// Connect failure, reset or timeout.
    NoAnswer,
}

/// What an answer with this status says about the host.
pub(crate) fn classify(status: u16, has_retry_after: bool) -> Outcome {
    match status {
        429 => Outcome::Throttled,
        503 if has_retry_after => Outcome::Throttled,
        502..=504 => Outcome::Gateway,
        _ => Outcome::Good,
    }
}

/// `Retry-After` as a wait: seconds (an HTTP date is not read; it gives the default wait).
pub(crate) fn parse_retry_after(v: &str) -> Option<Duration> {
    v.trim()
        .parse::<u64>()
        .ok()
        .map(|s| Duration::from_secs(s).min(MAX_HOLD))
}

/// The wait before repeating a request for the `attempt`th time (1 for the first repeat).
pub(crate) fn backoff(attempt: u32, hold: Option<Duration>) -> Duration {
    hold.unwrap_or_else(|| Duration::from_millis(500u64 << attempt.saturating_sub(1).min(4)))
}

/// Sleep for `d`, or less when the scan is stopped.
pub(crate) async fn nap(ctl: &Control, d: Duration) {
    let end = Instant::now() + d;
    while !ctl.is_stopped() {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        tokio::time::sleep(left.min(Duration::from_millis(100))).await;
    }
}

struct Host {
    window: VecDeque<bool>,
    inflight: usize,
    limit: usize,
    hold: Option<Instant>,
    good_run: u32,
    last_cut: Option<Instant>,
}

impl Host {
    fn bad_ratio(&self) -> f64 {
        if self.window.is_empty() {
            return 0.0;
        }
        self.window.iter().filter(|b| **b).count() as f64 / self.window.len() as f64
    }

    fn overloaded(&self) -> bool {
        self.window.len() >= MIN_SAMPLES && self.bad_ratio() >= OVERLOAD_RATIO
    }
}

/// What the scan did about host health, for the report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Stats {
    /// Times the in-flight limit of a host was cut.
    pub backoffs: u64,
    /// The lowest in-flight limit any host was cut to (0 when never cut).
    pub lowest_limit: usize,
}

pub(crate) struct Health {
    max: usize,
    hosts: Mutex<HashMap<String, Host>>,
    stats: Mutex<Stats>,
}

/// A slot of one host's in-flight limit; given back on drop.
pub(crate) struct Permit<'a> {
    health: &'a Health,
    host: String,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut g = self
            .health
            .hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(h) = g.get_mut(&self.host) {
            h.inflight = h.inflight.saturating_sub(1);
        }
    }
}

impl Health {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            hosts: Mutex::default(),
            stats: Mutex::default(),
        }
    }

    fn host<'a>(&self, g: &'a mut HashMap<String, Host>, host: &str) -> &'a mut Host {
        let max = self.max;
        g.entry(host.to_string()).or_insert_with(|| Host {
            window: VecDeque::new(),
            inflight: 0,
            limit: max,
            hold: None,
            good_run: 0,
            last_cut: None,
        })
    }

    /// Wait for a slot to `host`: the host's in-flight limit and any hold it asked for. `None` when the scan is
    /// stopped meanwhile.
    pub(crate) async fn enter(&self, host: &str, ctl: &Control) -> Option<Permit<'_>> {
        loop {
            if ctl.is_stopped() {
                return None;
            }
            let wait = {
                let mut g = self
                    .hosts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let h = self.host(&mut g, host);
                let now = Instant::now();
                match h.hold {
                    Some(t) if t > now => t - now,
                    _ if h.inflight < h.limit => {
                        h.inflight += 1;
                        return Some(Permit {
                            health: self,
                            host: host.to_string(),
                        });
                    }
                    _ => Duration::from_millis(10),
                }
            };
            tokio::time::sleep(wait.min(Duration::from_millis(250))).await;
        }
    }

    /// Learn from an outcome. `hold` is the wait the host asked for.
    pub(crate) fn record(&self, host: &str, outcome: Outcome, hold: Option<Duration>) {
        let mut cut_to = None;
        {
            let mut g = self
                .hosts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let h = self.host(&mut g, host);
            h.window.push_back(outcome != Outcome::Good);
            while h.window.len() > WINDOW {
                h.window.pop_front();
            }
            if outcome == Outcome::Good {
                h.good_run += 1;
                if h.good_run >= RECOVER_AFTER && h.limit < self.max {
                    h.limit += 1;
                    h.good_run = 0;
                }
            } else {
                h.good_run = 0;
                if let Some(d) = hold {
                    let until = Instant::now() + d.min(MAX_HOLD);
                    h.hold = Some(h.hold.map_or(until, |t| t.max(until)));
                }
                let cut = outcome == Outcome::Throttled || h.overloaded();
                if cut && h.last_cut.is_none_or(|t| t.elapsed() > CUT_GAP) {
                    h.limit = (h.limit / 2).max(1);
                    h.last_cut = Some(Instant::now());
                    cut_to = Some(h.limit);
                }
            }
        }
        if let Some(limit) = cut_to {
            let mut s = self
                .stats
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            s.backoffs += 1;
            s.lowest_limit = if s.lowest_limit == 0 {
                limit
            } else {
                s.lowest_limit.min(limit)
            };
        }
    }

    /// Whether the recent answers of `host` say it is overloaded.
    pub(crate) fn overloaded(&self, host: &str) -> bool {
        let mut g = self
            .hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.host(&mut g, host).overloaded()
    }

    pub(crate) fn stats(&self) -> Stats {
        *self
            .stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_retry_after_makes_a_bare_503_a_throttle() {
        assert_eq!(classify(429, false), Outcome::Throttled);
        assert_eq!(classify(503, true), Outcome::Throttled);
        assert_eq!(classify(503, false), Outcome::Gateway);
        assert_eq!(classify(500, false), Outcome::Good);
        assert_eq!(classify(200, true), Outcome::Good);
    }

    #[test]
    fn a_throttle_halves_the_limit_once_per_burst_and_good_answers_win_it_back() {
        let h = Health::new(8);
        h.record("a", Outcome::Throttled, None);
        h.record("a", Outcome::Throttled, None);
        assert_eq!(h.stats().backoffs, 1);
        assert_eq!(h.stats().lowest_limit, 4);
        for _ in 0..RECOVER_AFTER {
            h.record("a", Outcome::Good, None);
        }
        let g = h.hosts.lock().unwrap();
        assert_eq!(g["a"].limit, 5);
    }

    #[test]
    fn a_host_is_overloaded_by_the_pattern_not_by_one_answer() {
        let h = Health::new(4);
        for _ in 0..20 {
            h.record("a", Outcome::Good, None);
        }
        h.record("a", Outcome::Gateway, None);
        assert!(!h.overloaded("a"));
        for _ in 0..12 {
            h.record("a", Outcome::NoAnswer, None);
        }
        assert!(h.overloaded("a"));
        assert!(!h.overloaded("other"));
    }

    #[test]
    fn retry_after_is_read_in_seconds_and_capped() {
        assert_eq!(parse_retry_after(" 3 "), Some(Duration::from_secs(3)));
        assert_eq!(parse_retry_after("9999"), Some(MAX_HOLD));
        assert_eq!(parse_retry_after("Wed, 21 Oct 2026 07:28:00 GMT"), None);
        assert_eq!(backoff(1, None), Duration::from_millis(500));
        assert_eq!(backoff(3, None), Duration::from_millis(2000));
        assert_eq!(backoff(2, Some(Duration::from_secs(7))), Duration::from_secs(7));
    }

    #[tokio::test]
    async fn the_limit_holds_requests_back_until_a_slot_is_free() {
        let h = Health::new(1);
        let ctl = Control::default();
        let first = h.enter("a", &ctl).await.unwrap();
        let waiting = tokio::time::timeout(Duration::from_millis(60), h.enter("a", &ctl)).await;
        assert!(waiting.is_err());
        drop(first);
        assert!(h.enter("a", &ctl).await.is_some());
    }
}
