//! The response-time hint: a point whose answer time moves with one kind of input is worth a closer look.
//!
//! Every exchange of a point is timed already. The requests that a check sends are grouped by what they put into the
//! request (a quote, dot-dot sequences, angle brackets, shell characters, wildcards) and compared with the answers to
//! the unmodified request. A group that is slower or faster than the unmodified request by far more than its own
//! noise, nearly every time, and again on a repeat measured next to fresh baseline requests, is reported as an
//! informational hint and gets more probes of the checks that kind of input belongs to.
//!
//! A hint is never a finding: it is `Info` severity and `Tentative`, so it is a `note` in SARIF and never counts
//! toward a failing threshold, and it never changes the confidence of anything. Samples are taken from the time
//! after the gate admitted the request, and not at all from a request that had to wait for the rate limit.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{Confidence, Finding, Point, Req, Severity, Shared, Strength, checks};

pub const TIMING_HINT: &str = "active-timing-hint";

/// How many extra requests one point may be sent because of a hint.
const EXTRA_REQUESTS: u64 = 60;
/// The unmodified request sent before the checks start and after they end, besides the ones the checks send.
const BASELINES: usize = 2;
/// A group needs this many samples, and so does the baseline.
const MIN_SAMPLES: usize = 3;
/// The smallest change that is worth a note, whatever the noise.
const MIN_SHIFT_MS: f64 = 50.0;
/// The noise is never taken to be smaller than this.
const MIN_SPREAD_MS: f64 = 20.0;
/// A baseline this slow is dominated by something other than the request.
const SLOW_BASELINE_MS: f64 = 1000.0;
/// A probe this slow is a sleep the scanner asked for, not a hint.
const SLEEP_MS: f64 = 1500.0;

/// What a request put into the request that the unmodified one did not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Class {
    /// The unmodified request.
    Plain,
    Quote,
    DoubleQuote,
    Dots,
    Angle,
    Shell,
    Wild,
}

impl Class {
    fn describe(self) -> &'static str {
        match self {
            Class::Plain => "no change",
            Class::Quote => "a single quote",
            Class::DoubleQuote => "a double quote",
            Class::Dots => "dot-dot path sequences",
            Class::Angle => "angle brackets",
            Class::Shell => "shell characters",
            Class::Wild => "wildcard characters",
        }
    }
}

/// What the point's exchanges so far look like: the timings by class and one request of each class to repeat.
struct Log {
    base: Vec<u8>,
    ms: HashMap<Class, Vec<f64>>,
    repeat: HashMap<Class, Vec<u8>>,
}

tokio::task_local! {
    static LOG: Arc<Mutex<Log>>;
    /// A strength to use instead of the scan's own (the extra probes after a hint use the strongest).
    static STRENGTH: Cell<Option<Strength>>;
}

/// The strength the checks should use right now.
pub(crate) fn strength(scan: Strength) -> Strength {
    STRENGTH.try_with(Cell::get).ok().flatten().unwrap_or(scan)
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || hay.len() < needle.len() {
        return 0;
    }
    hay.windows(needle.len())
        .filter(|w| w.eq_ignore_ascii_case(needle))
        .count()
}

/// The kind of input `raw` carries beyond `base`: the first of these that appears more often in it, as itself or
/// percent-encoded. `None` for a request that has something else added (a number, a marker): it is neither the
/// baseline nor a class worth timing.
fn classify(raw: &[u8], base: &[u8]) -> Option<Class> {
    if raw == base {
        return Some(Class::Plain);
    }
    let more = |forms: &[&[u8]]| {
        forms.iter().map(|f| count(raw, f)).sum::<usize>()
            > forms.iter().map(|f| count(base, f)).sum::<usize>()
    };
    let classes: [(Class, &[&[u8]]); 6] = [
        (Class::Quote, &[b"'", b"%27"]),
        (Class::DoubleQuote, &[b"\"", b"%22"]),
        (Class::Dots, &[b"../", b"..%2f", b"..\\", b"..%5c"]),
        (Class::Angle, &[b"<", b"%3c"]),
        (
            Class::Shell,
            &[b";", b"|", b"`", b"$(", b"%3b", b"%7c", b"%60", b"%24"],
        ),
        (Class::Wild, &[b"*", b"%2a"]),
    ];
    classes.iter().find(|(_, forms)| more(forms)).map(|(c, _)| *c)
}

/// Called with every request a check sends and how long its answer took.
pub(crate) fn record(raw: &[u8], elapsed: Duration) {
    let ms = elapsed.as_secs_f64() * 1000.0;
    if ms >= SLEEP_MS {
        return;
    }
    let _ = LOG.try_with(|l| {
        let Ok(mut l) = l.lock() else { return };
        let Some(class) = classify(raw, &l.base) else {
            return;
        };
        l.ms.entry(class).or_default().push(ms);
        l.repeat.entry(class).or_insert_with(|| raw.to_vec());
    });
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    if n == 0 {
        0.0
    } else if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    }
}

/// The noise of a set of timings: 1.4826 times the median absolute deviation (the standard deviation, for a normal
/// spread, without being pulled by the odd slow answer), and never less than [`MIN_SPREAD_MS`].
fn spread(v: &[f64]) -> f64 {
    let m = median(v);
    let dev: Vec<f64> = v.iter().map(|x| (x - m).abs()).collect();
    (1.4826 * median(&dev)).max(MIN_SPREAD_MS)
}

/// How much slower (positive) or faster (negative) the group is than the baseline, in ms, when it is a clear and
/// steady difference: enough samples on both sides, a baseline that is not slow, a shift of at least 50 ms and five
/// spreads, and more than 80% of the group on that side of the baseline's median by more than a spread.
pub(crate) fn shift(base: &[f64], group: &[f64]) -> Option<f64> {
    if base.len() < MIN_SAMPLES || group.len() < MIN_SAMPLES {
        return None;
    }
    let (mb, mg, sb) = (median(base), median(group), spread(base));
    if mb >= SLOW_BASELINE_MS {
        return None;
    }
    let d = mg - mb;
    if d.abs() < MIN_SHIFT_MS.max(5.0 * sb) {
        return None;
    }
    let steady = group.iter().filter(|x| (**x - mb) * d.signum() > sb).count();
    (steady as f64 > 0.8 * group.len() as f64).then_some(d)
}

/// Run the point's checks, then look at how its answers were timed.
pub(crate) async fn run(sh: &Shared, req: &Req, point: &Point) {
    if !sh.opts.enabled(TIMING_HINT) || *point == Point::Whole {
        checks::run(sh, req, point).await;
        return;
    }
    let log = Arc::new(Mutex::new(Log {
        base: req.bytes(None),
        ms: HashMap::new(),
        repeat: HashMap::new(),
    }));
    LOG.scope(log.clone(), async {
        for _ in 0..BASELINES {
            if sh.send(req, req.bytes(None)).await.is_none() {
                break;
            }
        }
        checks::run(sh, req, point).await;
        let _ = sh.send(req, req.bytes(None)).await;
    })
    .await;
    // The analysis sends its repeat requests outside the log: they are not part of what it is judging.
    let (base, groups) = {
        let Ok(l) = log.lock() else { return };
        (
            l.ms.get(&Class::Plain).cloned().unwrap_or_default(),
            l.ms.iter()
                .filter(|(c, _)| **c != Class::Plain)
                .filter_map(|(c, v)| Some((*c, v.clone(), l.repeat.get(c)?.clone())))
                .collect::<Vec<_>>(),
        )
    };
    for (class, samples, probe) in groups {
        if shift(&base, &samples).is_none() {
            continue;
        }
        let Some(d) = confirm(sh, req, &probe).await else {
            continue;
        };
        sh.report(Finding {
            check: TIMING_HINT.into(),
            title: "Response time changes with the input (hint)".into(),
            severity: Severity::Info,
            confidence: Confidence::Tentative,
            url: req.base_url(),
            point: req.label(point),
            payload: String::new(),
            detail: format!(
                "Answers to requests with {} in {} took {:.0} ms {} than the unmodified request ({} samples, \
                 median {:.0} ms against {:.0} ms), and again on a repeat measured next to new baseline requests. \
                 This is not a finding: it only says the application treats that input differently, so the point \
                 got more probes of the checks that go with it.",
                class.describe(),
                req.label(point),
                d.abs(),
                if d > 0.0 { "longer" } else { "less" },
                samples.len(),
                median(&samples),
                median(&base),
            ),
            remediation: "Nothing to fix from this note alone; read any findings reported for this point.".into(),
            cwe: vec![],
            flow_id: 0,
        });
        extra_probes(sh, req, point, class).await;
    }
}

/// The group's probe and the unmodified request, alternately, three times each, outside the log: whether the shift is
/// still there. Returns it in ms.
async fn confirm(sh: &Shared, req: &Req, probe: &[u8]) -> Option<f64> {
    let (mut base, mut group) = (Vec::new(), Vec::new());
    for _ in 0..MIN_SAMPLES {
        group.push(sh.send(req, probe.to_vec()).await?.elapsed.as_secs_f64() * 1000.0);
        base.push(sh.send(req, req.bytes(None)).await?.elapsed.as_secs_f64() * 1000.0);
    }
    shift(&base, &group)
}

/// More probes of the checks the kind of input belongs to, at the strongest setting, unless the check has found
/// something here already, and at most [`EXTRA_REQUESTS`] requests.
async fn extra_probes(sh: &Shared, req: &Req, point: &Point, class: Class) {
    let before = sh.request_count();
    let done = |sh: &Shared| sh.request_count().saturating_sub(before) >= EXTRA_REQUESTS;
    STRENGTH
        .scope(Cell::new(Some(Strength::High)), async {
            for id in checks::family(class_family(class)) {
                if done(sh) {
                    break;
                }
                if sh.opts.enabled(id) && !sh.has_finding(req, point, id) {
                    checks::run_check(sh, req, point, id).await;
                }
            }
        })
        .await;
}

fn class_family(c: Class) -> &'static str {
    match c {
        Class::Quote | Class::DoubleQuote => "quote",
        Class::Dots => "dots",
        Class::Angle => "angle",
        Class::Shell => "shell",
        Class::Wild => "wild",
        Class::Plain => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &[f64] = &[100.0, 104.0, 98.0, 101.0, 99.0];

    #[test]
    fn a_clear_steady_shift_is_flagged_in_either_direction() {
        assert!(shift(BASE, &[300.0, 310.0, 295.0, 305.0]).unwrap() > 150.0);
        assert!(shift(&[400.0, 405.0, 395.0, 402.0], &[100.0, 101.0, 99.0, 100.0]).unwrap() < -250.0);
    }

    #[test]
    fn noise_a_small_shift_and_too_few_samples_are_not() {
        // Jittery baseline: a 60 ms move is within five spreads.
        let noisy = [100.0, 220.0, 90.0, 260.0, 110.0, 180.0];
        assert!(shift(&noisy, &[170.0, 175.0, 165.0]).is_none());
        // Steady baseline, but the shift is under 50 ms.
        assert!(shift(BASE, &[130.0, 131.0, 129.0]).is_none());
        // Too few samples either side.
        assert!(shift(&BASE[..2], &[300.0, 310.0, 295.0]).is_none());
        assert!(shift(BASE, &[300.0, 310.0]).is_none());
    }

    #[test]
    fn one_slow_answer_does_not_make_a_group() {
        // The median moves, but fewer than 80% of the group are clearly off the baseline.
        assert!(shift(BASE, &[300.0, 101.0, 99.0, 300.0, 100.0]).is_none());
        assert!(shift(BASE, &[900.0, 100.0, 101.0, 99.0, 98.0]).is_none());
    }

    #[test]
    fn a_slow_baseline_is_not_judged() {
        assert!(shift(&[1200.0, 1210.0, 1190.0], &[2500.0, 2510.0, 2490.0]).is_none());
    }

    #[test]
    fn the_spread_has_a_floor() {
        assert_eq!(spread(&[100.0, 100.0, 100.0]), MIN_SPREAD_MS);
        assert!(spread(&[100.0, 200.0, 300.0, 400.0, 500.0]) > 100.0);
    }

    #[test]
    fn requests_are_classified_by_what_they_add() {
        let base = b"GET /a?id=1 HTTP/1.1\r\n\r\n";
        assert_eq!(classify(base, base), Some(Class::Plain));
        assert_eq!(
            classify(b"GET /a?id=1%27 HTTP/1.1\r\n\r\n", base),
            Some(Class::Quote)
        );
        assert_eq!(
            classify(b"GET /a?id=1' HTTP/1.1\r\n\r\n", base),
            Some(Class::Quote)
        );
        assert_eq!(
            classify(b"GET /a?id=1%22 HTTP/1.1\r\n\r\n", base),
            Some(Class::DoubleQuote)
        );
        assert_eq!(
            classify(b"GET /a?id=../../x HTTP/1.1\r\n\r\n", base),
            Some(Class::Dots)
        );
        assert_eq!(
            classify(b"GET /a?id=%3Cb HTTP/1.1\r\n\r\n", base),
            Some(Class::Angle)
        );
        assert_eq!(
            classify(b"GET /a?id=1;id HTTP/1.1\r\n\r\n", base),
            Some(Class::Shell)
        );
        assert_eq!(classify(b"GET /a?id=* HTTP/1.1\r\n\r\n", base), Some(Class::Wild));
        // A marker or a number only: neither the baseline nor a class.
        assert_eq!(classify(b"GET /a?id=7482 HTTP/1.1\r\n\r\n", base), None);
        // A quote that was already there is not an addition.
        let quoted = b"GET /a?id=%27 HTTP/1.1\r\n\r\n";
        assert_eq!(classify(quoted, quoted), Some(Class::Plain));
        assert_eq!(classify(quoted, base), Some(Class::Quote));
    }

    #[test]
    fn sleep_probes_are_not_samples() {
        let log = Arc::new(Mutex::new(Log {
            base: b"x".to_vec(),
            ms: HashMap::new(),
            repeat: HashMap::new(),
        }));
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(LOG.scope(log.clone(), async {
            record(b"x", Duration::from_millis(80));
            record(b"x", Duration::from_secs(2));
        }));
        assert_eq!(log.lock().unwrap().ms[&Class::Plain], vec![80.0]);
    }
}
