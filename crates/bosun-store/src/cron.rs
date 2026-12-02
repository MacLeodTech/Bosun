//! Cron-style times for scheduled scans (WP-84): the usual five fields, evaluated in UTC.
//!
//! `minute hour day-of-month month day-of-week`, each field a list of `*`, `n`, `a-b`, `*/s`, `a-b/s` or `a/s`
//! (`a/s` means `a` to the field's end). Months and weekdays may be three-letter English names; weekday 7 is Sunday
//! like 0. As in Vixie cron, when both day-of-month and day-of-week are restricted a day matches if either does.
//! `@hourly`, `@daily`, `@weekly` and `@monthly` are accepted. There are no seconds, no time zones and no `?`, `L`
//! or `#`: UTC keeps a schedule's meaning the same on every machine and across daylight-saving changes.
//!
//! Hand-written because the date arithmetic needed is small and a dependency is not: the parser reads text a user
//! typed into an API, so it is fuzzed (`cron_expr`) and must never panic.

use std::fmt;

/// The longest expression accepted.
pub const MAX_LEN: usize = 120;
/// How far ahead [`Cron::next_after`] looks: enough for a 29th of February (eight years covers the century rule).
const HORIZON_DAYS: i64 = 366 * 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    dom_any: bool,
    dow_any: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronError(pub String);

impl fmt::Display for CronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CronError {}

fn err<T>(m: impl Into<String>) -> Result<T, CronError> {
    Err(CronError(m.into()))
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

fn value(tok: &str, lo: u32, hi: u32, names: &[&str], name_base: u32) -> Result<u32, CronError> {
    if tok.is_empty() {
        return err("an empty value");
    }
    let n = if tok.bytes().all(|b| b.is_ascii_digit()) {
        if tok.len() > 3 {
            return err("a number is out of range");
        }
        tok.parse::<u32>().map_err(|_| CronError("not a number".into()))?
    } else {
        let l = tok.to_ascii_lowercase();
        match names.iter().position(|n| *n == l) {
            Some(i) => i as u32 + name_base,
            None => return err("not a number or a name"),
        }
    };
    if n < lo || n > hi {
        return err(format!("{n} is outside {lo} to {hi}"));
    }
    Ok(n)
}

/// One field to a bit mask (bit n set when n matches). Also says whether the field was a bare `*`.
fn field(text: &str, lo: u32, hi: u32, names: &[&str], name_base: u32) -> Result<(u64, bool), CronError> {
    let mut mask = 0u64;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let s = s
                    .parse::<u32>()
                    .ok()
                    .filter(|s| (1..=100).contains(s))
                    .ok_or_else(|| CronError("a step must be a number from 1 to 100".into()))?;
                (r, Some(s))
            }
            None => (part, None),
        };
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once('-') {
            (
                value(a, lo, hi, names, name_base)?,
                value(b, lo, hi, names, name_base)?,
            )
        } else {
            let a = value(range, lo, hi, names, name_base)?;
            (a, if step.is_some() { hi } else { a })
        };
        if a > b {
            return err(format!("the range {a}-{b} runs backwards"));
        }
        let mut n = a;
        while n <= b {
            mask |= 1 << n;
            n += step.unwrap_or(1);
        }
    }
    Ok((mask, text == "*"))
}

impl Cron {
    pub fn parse(text: &str) -> Result<Self, CronError> {
        let text = text.trim();
        if text.len() > MAX_LEN {
            return err(format!("at most {MAX_LEN} characters"));
        }
        if text.chars().any(|c| c.is_control() && c != '\t') {
            return err("control characters are not allowed");
        }
        let text = match text {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            t => t,
        };
        let f: Vec<&str> = text.split_whitespace().collect();
        if f.len() != 5 {
            return err("expected 5 fields: minute hour day-of-month month day-of-week");
        }
        let at =
            |r: Result<(u64, bool), CronError>, what: &str| r.map_err(|e| CronError(format!("{what}: {e}")));
        let (minutes, _) = at(field(f[0], 0, 59, &[], 0), "minute")?;
        let (hours, _) = at(field(f[1], 0, 23, &[], 0), "hour")?;
        let (days, dom_any) = at(field(f[2], 1, 31, &[], 0), "day of month")?;
        let (months, _) = at(field(f[3], 1, 12, &MONTHS, 1), "month")?;
        let (mut weekdays, dow_any) = at(field(f[4], 0, 7, &DAYS, 0), "day of week")?;
        if weekdays & (1 << 7) != 0 {
            weekdays = (weekdays | 1) & !(1 << 7);
        }
        Ok(Self {
            minutes,
            hours,
            days,
            months,
            weekdays,
            dom_any,
            dow_any,
        })
    }

    fn day_matches(&self, month: u32, dom: u32, dow: u32) -> bool {
        if self.months & (1 << month) == 0 {
            return false;
        }
        let d = self.days & (1 << dom) != 0;
        let w = self.weekdays & (1 << dow) != 0;
        match (self.dom_any, self.dow_any) {
            (false, false) => d || w,
            (true, false) => w,
            (false, true) => d,
            (true, true) => true,
        }
    }

    /// The first matching minute strictly after `after_ms` (milliseconds since the epoch, UTC), or `None` when
    /// nothing matches within eight years (such as 31 February).
    pub fn next_after(&self, after_ms: i64) -> Option<i64> {
        let first_minute = after_ms.div_euclid(60_000).checked_add(1)?;
        let day0 = first_minute.div_euclid(1440);
        let start_min = first_minute.rem_euclid(1440) as u32;
        for i in 0..HORIZON_DAYS {
            let day = day0.checked_add(i)?;
            let (month, dom) = civil(day);
            let dow = (day + 4).rem_euclid(7) as u32; // 1970-01-01 was a Thursday
            if !self.day_matches(month, dom, dow) {
                continue;
            }
            let from = if i == 0 { start_min } else { 0 };
            for h in from / 60..24 {
                if self.hours & (1 << h) == 0 {
                    continue;
                }
                let m_from = if i == 0 && h == from / 60 { from % 60 } else { 0 };
                if let Some(m) = (m_from..60).find(|m| self.minutes & (1 << m) != 0) {
                    return day
                        .checked_mul(1440)?
                        .checked_add(i64::from(h) * 60 + i64::from(m))?
                        .checked_mul(60_000);
                }
            }
        }
        None
    }

    /// The smallest gap, in seconds, between the next `n` runs after `after_ms` (`None` if there is no run).
    pub fn min_gap_secs(&self, after_ms: i64, n: usize) -> Option<i64> {
        let mut prev = self.next_after(after_ms)?;
        let mut gap: Option<i64> = None;
        for _ in 0..n {
            let Some(next) = self.next_after(prev) else { break };
            let g = (next - prev) / 1000;
            gap = Some(gap.map_or(g, |x| x.min(g)));
            prev = next;
        }
        gap
    }
}

/// (month 1-12, day of month) of a day count since 1970-01-01 (proleptic Gregorian; Hinnant's algorithm).
fn civil(days: i64) -> (u32, u32) {
    let z = days + 719_468;
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-02 00:00:00 UTC (a Wednesday).
    const T: i64 = 1_796_169_600_000;
    const MIN: i64 = 60_000;
    const HOUR: i64 = 60 * MIN;
    const DAY: i64 = 24 * HOUR;

    fn next(expr: &str, after: i64) -> Option<i64> {
        Cron::parse(expr).unwrap().next_after(after)
    }

    #[test]
    fn the_anchor_is_a_wednesday_at_midnight() {
        assert_eq!(T % DAY, 0);
        assert_eq!(((T / DAY) + 4).rem_euclid(7), 3);
        assert_eq!(civil(T / DAY), (12, 2));
    }

    #[test]
    fn fields_lists_ranges_and_steps_find_the_next_minute() {
        assert_eq!(next("* * * * *", T), Some(T + MIN));
        assert_eq!(next("30 2 * * *", T), Some(T + 2 * HOUR + 30 * MIN));
        // Strictly after: standing on a match moves to the next one.
        assert_eq!(
            next("30 2 * * *", T + 2 * HOUR + 30 * MIN),
            Some(T + DAY + 2 * HOUR + 30 * MIN)
        );
        assert_eq!(next("*/15 * * * *", T + MIN), Some(T + 15 * MIN));
        assert_eq!(next("5,50 1-2 * * *", T), Some(T + HOUR + 5 * MIN));
        assert_eq!(next("10-20/5 0 * * *", T + 16 * MIN), Some(T + 20 * MIN));
        assert_eq!(next("50/5 0 * * *", T + 51 * MIN), Some(T + 55 * MIN));
        assert_eq!(next("@hourly", T + MIN), Some(T + HOUR));
        assert_eq!(next("@daily", T), Some(T + DAY));
        assert_eq!(next("@monthly", T), Some(T + 30 * DAY));
        // A Sunday is 4 days after that Wednesday; names and 7 both mean Sunday.
        assert_eq!(next("0 0 * * 0", T), Some(T + 4 * DAY));
        assert_eq!(next("0 0 * * SUN", T), Some(T + 4 * DAY));
        assert_eq!(next("0 0 * * 7", T), Some(T + 4 * DAY));
        assert_eq!(next("@weekly", T), Some(T + 4 * DAY));
        assert_eq!(next("0 0 * jan *", T), Some(T + 30 * DAY));
    }

    #[test]
    fn day_of_month_and_weekday_combine_as_in_vixie_cron_and_odd_dates_are_found() {
        // Both restricted: either matches. The 3rd (tomorrow) comes before Friday.
        assert_eq!(next("0 0 3 * fri", T), Some(T + DAY));
        // Only one restricted: it alone decides.
        assert_eq!(next("0 0 * * fri", T), Some(T + 2 * DAY));
        // 29 February is found in a leap year only (2028-02-29).
        let leap = next("0 0 29 2 *", T).unwrap();
        assert_eq!(civil(leap / DAY), (2, 29));
        assert_eq!(leap, 1_835_395_200_000);
        // 31 February never happens.
        assert_eq!(next("0 0 31 2 *", T), None);
    }

    #[test]
    fn bad_expressions_are_refused_with_a_reason() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "5-1 * * * *",
            "*/0 * * * *",
            "*/x * * * *",
            "a * * * *",
            "1,,2 * * * *",
            "1- * * * *",
            "-1 * * * *",
            "1/ * * * *",
            "* * * foo *",
            "9999 * * * *",
            "? * * * *",
            "@yearly",
        ] {
            assert!(Cron::parse(bad).is_err(), "{bad:?} should not parse");
        }
        assert!(Cron::parse(&"1,".repeat(100)).is_err());
        assert!(Cron::parse("0 0 * * *\u{0}").is_err());
    }

    #[test]
    fn the_smallest_gap_tells_a_frequent_expression_from_a_rare_one() {
        let c = Cron::parse("*/10 * * * *").unwrap();
        assert_eq!(c.min_gap_secs(T, 20), Some(600));
        let c = Cron::parse("0,2 * * * *").unwrap();
        assert_eq!(c.min_gap_secs(T, 20), Some(120));
        let c = Cron::parse("0 0 * * *").unwrap();
        assert_eq!(c.min_gap_secs(T, 5), Some(86_400));
        assert_eq!(Cron::parse("0 0 31 2 *").unwrap().min_gap_secs(T, 5), None);
    }

    #[test]
    fn extreme_times_do_not_panic() {
        let c = Cron::parse("* * * * *").unwrap();
        let _ = c.next_after(i64::MAX);
        let _ = c.next_after(i64::MIN);
        let _ = c.next_after(0);
        assert_eq!(c.next_after(-1), Some(0));
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn parsing_never_panics_and_a_found_time_is_a_minute_boundary_and_the_first(
            s in "\\PC{0,60}",
            after in 0i64..4_000_000_000_000,
        ) {
            if let Ok(c) = Cron::parse(&s)
                && let Some(n) = c.next_after(after)
            {
                prop_assert!(n > after && n % 60_000 == 0);
                // Searching again from just before it finds the same minute, so nothing earlier matched.
                prop_assert_eq!(c.next_after(n - 60_000), Some(n));
            }
        }

        #[test]
        fn a_step_lands_on_a_multiple_within_the_hour(step in 1u32..30, after in 0i64..4_000_000_000_000) {
            let c = Cron::parse(&format!("*/{step} * * * *")).unwrap();
            let n = c.next_after(after).unwrap();
            prop_assert_eq!((n / 60_000 % 60) % i64::from(step), 0);
            prop_assert!(n - after <= 60 * 60_000);
        }
    }
}
