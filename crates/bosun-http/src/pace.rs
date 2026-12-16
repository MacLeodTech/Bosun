//! Keeping a scan under a site's rate limit.
//!
//! A [`Pace`] says "at most N requests per window to one host". Every send waits for its slot, so the scan slows
//! to the limit instead of being blocked for going over it. It also learns from the site: a `429` (or a `503` with
//! `Retry-After`) halves the speed and holds the host off for the time the site asks, and rate-limit headers
//! (`X-RateLimit-Limit`, `-Remaining`, `-Reset`, `RateLimit-*`) are read, so the limit the site announces is known.
//! After a long run of good answers the speed creeps back toward the configured pace, never above it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The longest a host is held off by one answer, whatever it asked for.
const MAX_HOLD: Duration = Duration::from_secs(120);
/// The slowest the pace gets by backing off: one request every this long.
const MAX_INTERVAL: Duration = Duration::from_secs(10);
/// Good answers in a row before the speed recovers one step.
const RECOVER_AFTER: u32 = 50;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PaceStats {
    pub requests: u64,
    /// Answers that said "slow down".
    pub limited: u64,
    /// Time spent waiting for slots and holds, milliseconds.
    pub waited_ms: u64,
    /// The gap between requests now, milliseconds (it grows when the site pushes back).
    pub interval_ms: u64,
    /// The limit the site announced in a header, requests per its window.
    pub announced_limit: Option<u32>,
}

#[derive(Debug)]
struct State {
    floor: Duration,
    interval: Duration,
    next: HashMap<String, Instant>,
    hold: HashMap<String, Instant>,
    good: u32,
    stats: PaceStats,
}

#[derive(Debug)]
pub struct Pacer {
    st: Mutex<State>,
}

/// A shared handle: the same pace for everything that holds a clone. Two handles are equal when they are the same pace.
#[derive(Debug, Clone)]
pub struct Pace(Arc<Pacer>);

impl PartialEq for Pace {
    fn eq(&self, o: &Self) -> bool {
        Arc::ptr_eq(&self.0, &o.0)
    }
}
impl Eq for Pace {}

/// `5/s`, `100/min`, `30/10s`, `1000/h`, or a bare number for requests a second.
pub fn parse_rate(s: &str) -> Result<(u32, Duration), String> {
    let bad = || format!("{s:?} is not a rate: use 5/s, 100/min, 30/10s or 1000/h");
    let (n, per) = s.trim().split_once('/').unwrap_or((s.trim(), "s"));
    let n: u32 = n.trim().parse().map_err(|_| bad())?;
    let per = per.trim();
    let digits = per.chars().take_while(char::is_ascii_digit).collect::<String>();
    let unit = &per[digits.len()..];
    let count: u64 = if digits.is_empty() {
        1
    } else {
        digits.parse().map_err(|_| bad())?
    };
    let secs = match unit {
        "s" | "sec" | "second" => 1,
        "m" | "min" | "minute" => 60,
        "h" | "hr" | "hour" => 3600,
        _ => return Err(bad()),
    };
    if n == 0 || count == 0 || count * secs > 86_400 {
        return Err(bad());
    }
    Ok((n, Duration::from_secs(count * secs)))
}

impl Pace {
    /// At most `requests` per `per`, to each host. `requests` of 0 is taken as 1.
    pub fn new(requests: u32, per: Duration) -> Self {
        let interval = per / requests.max(1);
        Self(Arc::new(Pacer {
            st: Mutex::new(State {
                floor: interval,
                interval,
                next: HashMap::new(),
                hold: HashMap::new(),
                good: 0,
                stats: PaceStats::default(),
            }),
        }))
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        parse_rate(s).map(|(n, per)| Self::new(n, per))
    }

    /// Take the next slot for `host` and say how long to wait for it.
    pub fn reserve(&self, host: &str) -> Duration {
        let mut s = self.0.st.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let mut at = now;
        if let Some(t) = s.next.get(host) {
            at = at.max(*t);
        }
        if let Some(t) = s.hold.get(host) {
            at = at.max(*t);
        }
        let interval = s.interval;
        s.next.insert(host.to_string(), at + interval);
        s.stats.requests += 1;
        let wait = at - now;
        s.stats.waited_ms += wait.as_millis() as u64;
        wait
    }

    pub async fn wait(&self, host: &str) {
        let d = self.reserve(host);
        if !d.is_zero() {
            tokio::time::sleep(d).await;
        }
    }

    /// Learn from an answer: its status and the headers that speak of limits (`(name, value)` pairs, any case).
    pub fn observe(&self, host: &str, status: u16, headers: &[(String, String)]) {
        let get = |n: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.trim())
        };
        let num = |n: &str| get(n).and_then(|v| v.parse::<u64>().ok());
        let retry = get("retry-after")
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_secs);
        let mut s = self.0.st.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = num("x-ratelimit-limit").or_else(|| num("ratelimit-limit")) {
            s.stats.announced_limit = u32::try_from(l).ok();
        }
        let remaining = num("x-ratelimit-remaining").or_else(|| num("ratelimit-remaining"));
        // Reset is seconds to wait for most servers, and an epoch time for a few.
        let reset = num("x-ratelimit-reset")
            .or_else(|| num("ratelimit-reset"))
            .map(|r| {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                Duration::from_secs(if r > 1_000_000_000 {
                    r.saturating_sub(now)
                } else {
                    r
                })
            });
        let pushed_back = status == 429 || (status == 503 && retry.is_some());
        let out_of_budget = remaining == Some(0);
        if pushed_back || out_of_budget {
            s.stats.limited += u64::from(pushed_back);
            s.good = 0;
            if pushed_back {
                let slower = (s.interval * 2).clamp(Duration::from_millis(100), MAX_INTERVAL);
                s.interval = s.interval.max(slower);
            }
            let hold = retry
                .or(reset)
                .unwrap_or(Duration::from_secs(if pushed_back { 2 } else { 0 }))
                .min(MAX_HOLD);
            if !hold.is_zero() {
                s.hold.insert(host.to_string(), Instant::now() + hold);
            }
        } else {
            s.good += 1;
            if s.good >= RECOVER_AFTER && s.interval > s.floor {
                s.good = 0;
                s.interval = s.floor.max(s.interval.mul_f64(0.8));
            }
        }
        s.stats.interval_ms = s.interval.as_millis() as u64;
    }

    pub fn stats(&self) -> PaceStats {
        let s = self.0.st.lock().unwrap_or_else(|e| e.into_inner());
        PaceStats {
            interval_ms: s.interval.as_millis() as u64,
            ..s.stats
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_are_read_in_seconds_minutes_and_hours() {
        assert_eq!(parse_rate("5/s"), Ok((5, Duration::from_secs(1))));
        assert_eq!(parse_rate("100/min"), Ok((100, Duration::from_secs(60))));
        assert_eq!(parse_rate("30/10s"), Ok((30, Duration::from_secs(10))));
        assert_eq!(parse_rate("1000/h"), Ok((1000, Duration::from_secs(3600))));
        assert_eq!(parse_rate("7"), Ok((7, Duration::from_secs(1))));
        for bad in ["", "0/s", "x/s", "5/fortnight", "5/0s", "5/99999h"] {
            assert!(parse_rate(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn slots_are_spaced_by_the_rate_and_kept_apart_per_host() {
        let p = Pace::new(10, Duration::from_secs(1));
        assert!(p.reserve("a").is_zero());
        let w = p.reserve("a");
        assert!(
            w > Duration::from_millis(80) && w <= Duration::from_millis(100),
            "{w:?}"
        );
        let w3 = p.reserve("a");
        assert!(w3 > Duration::from_millis(180), "{w3:?}");
        assert!(p.reserve("b").is_zero(), "another host has slots of its own");
    }

    #[test]
    fn a_429_slows_the_pace_and_holds_the_host_for_what_it_asked() {
        let p = Pace::new(10, Duration::from_secs(1));
        p.reserve("a");
        p.observe("a", 429, &[("Retry-After".into(), "3".into())]);
        let s = p.stats();
        assert_eq!((s.limited, s.interval_ms), (1, 200));
        let w = p.reserve("a");
        assert!(
            w > Duration::from_millis(2500) && w <= Duration::from_secs(3),
            "{w:?}"
        );
        // A hold is capped, whatever the site asks.
        p.observe("a", 429, &[("Retry-After".into(), "99999".into())]);
        assert!(p.reserve("a") <= MAX_HOLD + Duration::from_secs(1));
    }

    #[test]
    fn announced_limits_are_read_and_an_empty_budget_holds_off_until_the_reset() {
        let p = Pace::new(100, Duration::from_secs(1));
        p.observe(
            "a",
            200,
            &[
                ("X-RateLimit-Limit".into(), "60".into()),
                ("X-RateLimit-Remaining".into(), "0".into()),
                ("X-RateLimit-Reset".into(), "5".into()),
            ],
        );
        assert_eq!(p.stats().announced_limit, Some(60));
        assert_eq!(p.stats().limited, 0, "a 200 is not a refusal");
        assert!(p.reserve("a") > Duration::from_secs(4));
    }

    #[test]
    fn the_pace_recovers_after_good_answers_but_never_past_the_configured_rate() {
        let p = Pace::new(10, Duration::from_secs(1));
        p.observe("a", 429, &[]);
        assert_eq!(p.stats().interval_ms, 200);
        for _ in 0..(RECOVER_AFTER * 20) {
            p.observe("a", 200, &[]);
        }
        assert_eq!(p.stats().interval_ms, 100, "back to the floor, no faster");
    }
}
