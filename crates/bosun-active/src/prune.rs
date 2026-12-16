//! Skipping work that cannot give an answer.
//!
//! Every point of a target is tested with dozens of requests. When a target answers all of them the same way, with
//! a status that says "nothing here" (`404`, `403`, `405`...), the rest of its points will say the same, and the
//! requests are wasted. When the plain request works but the probes keep being rejected (`403`, `406`, `422`...),
//! an input filter or WAF is in front of the application, and sending the same probes on is only more of the same.
//!
//! The judgment is made from what the target has answered so far, never from an assumed status, and never from the
//! first answer alone. It is not final:
//!
//! - every [`SPOT`]th unit of a judged target still runs in full, so a target that turns out to be alive lifts the
//!   judgment by itself (the counts it adds change the mix);
//! - every skipped unit is counted and listed in the report with its reason, so nothing is silently clean;
//! - [`crate::Options::prune`] turns it off.
//!
//! Throttling is not judged here (see the health module): throttled answers never reach the count.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

/// Responses needed before a target that answers everything alike is judged.
const MIN_UNIFORM: u64 = 12;
/// Responses needed before a target that rejects probes is judged.
const MIN_BLOCKING: u64 = 30;
/// Every this many units of a judged target run anyway.
const SPOT: u64 = 8;

/// Statuses that mean "nothing here" or "not for you" when everything gets them.
const DEAD: &[u16] = &[401, 403, 404, 405, 410, 451, 501];
/// Statuses an input filter answers a rejected request with.
const REJECT: &[u16] = &[400, 401, 403, 405, 406, 409, 413, 414, 415, 421, 422, 451];

#[derive(Default)]
struct Target {
    total: u64,
    by_status: BTreeMap<u16, u64>,
    /// The status of the first answer, which is the unmodified request.
    first: Option<u16>,
    /// Units of this target that met a standing judgment.
    judged_units: u64,
}

/// A target left out, and why.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Skipped {
    pub url: String,
    pub reason: String,
    /// Units (points) not tested.
    pub units: usize,
}

#[derive(Default)]
pub(crate) struct Prune {
    targets: Mutex<HashMap<String, Target>>,
    skipped: Mutex<BTreeMap<(String, String), usize>>,
}

fn why(t: &Target) -> Option<String> {
    let (&top, &n) = t.by_status.iter().max_by_key(|(_, n)| **n)?;
    if t.total >= MIN_UNIFORM && n * 100 >= t.total * 95 && DEAD.contains(&top) {
        return Some(format!(
            "every answer was {top} ({})",
            match top {
                404 | 410 => "the page does not exist",
                401 | 403 => "sign-in or access is needed; give the scan a login or headers",
                405 => "the method is not allowed",
                _ => "nothing to test here",
            }
        ));
    }
    let first = t.first?;
    if t.total >= MIN_BLOCKING
        && (200..400).contains(&first)
        && REJECT.contains(&top)
        && n * 100 >= t.total * 80
    {
        return Some(format!(
            "{}% of the answers were {top} while the plain request got {first}: an input filter or WAF is \
             rejecting the probes",
            n * 100 / t.total
        ));
    }
    None
}

impl Prune {
    /// Count an answer from `target`.
    pub(crate) fn record(&self, target: &str, status: u16) {
        let mut g = self
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let t = g.entry(target.to_string()).or_default();
        t.total += 1;
        *t.by_status.entry(status).or_default() += 1;
        t.first.get_or_insert(status);
    }

    /// Whether to leave this unit of `target` out. Returns the reason, and counts the unit as skipped.
    pub(crate) fn skip(&self, target: &str) -> Option<String> {
        let reason = {
            let mut g = self
                .targets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let t = g.get_mut(target)?;
            let reason = why(t)?;
            t.judged_units += 1;
            if t.judged_units % SPOT == 0 {
                return None;
            }
            reason
        };
        *self
            .skipped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry((target.to_string(), reason.clone()))
            .or_default() += 1;
        Some(reason)
    }

    pub(crate) fn report(&self) -> Vec<Skipped> {
        self.skipped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|((url, reason), units)| Skipped {
                url: url.clone(),
                reason: reason.clone(),
                units: *units,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(p: &Prune, t: &str, statuses: &[(u16, u64)]) {
        for (s, n) in statuses {
            for _ in 0..*n {
                p.record(t, *s);
            }
        }
    }

    #[test]
    fn a_target_that_answers_everything_with_404_is_skipped_but_not_on_the_first_answers() {
        let p = Prune::default();
        feed(&p, "t", &[(404, 11)]);
        assert_eq!(p.skip("t"), None, "11 answers are too few to judge");
        feed(&p, "t", &[(404, 1)]);
        assert!(p.skip("t").unwrap().contains("does not exist"));
    }

    #[test]
    fn one_live_answer_among_many_keeps_a_target_in() {
        let p = Prune::default();
        feed(&p, "t", &[(404, 40), (200, 4)]);
        // 91% is not "everything": a live page that rejects most input is not a dead one.
        assert_eq!(p.skip("t"), None);
    }

    #[test]
    fn a_target_that_rejects_the_probes_but_serves_the_plain_request_is_a_waf() {
        let p = Prune::default();
        feed(&p, "t", &[(200, 1), (403, 29), (200, 4)]);
        let r = p.skip("t").unwrap();
        assert!(r.contains("WAF") && r.contains("403") && r.contains("200"), "{r}");
        // Varied answers (errors, results) are an application at work, not a filter.
        let q = Prune::default();
        feed(&q, "t", &[(200, 12), (500, 8), (403, 10), (302, 4)]);
        assert_eq!(q.skip("t"), None);
    }

    #[test]
    fn a_400_everywhere_is_validation_to_look_at_not_a_dead_page() {
        let p = Prune::default();
        feed(&p, "t", &[(400, 50)]);
        assert_eq!(
            p.skip("t"),
            None,
            "400 alone says nothing: the first answer was not a working page"
        );
    }

    #[test]
    fn every_eighth_unit_of_a_judged_target_still_runs_and_the_rest_are_counted() {
        let p = Prune::default();
        feed(&p, "t", &[(403, 20)]);
        let ran = (1..=16).filter(|_| p.skip("t").is_none()).count();
        assert_eq!(ran, 2);
        let r = p.report();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].units, 14);
        assert!(r[0].reason.contains("sign-in"));
    }

    #[test]
    fn the_judgment_lifts_when_the_spot_checks_find_the_target_alive() {
        let p = Prune::default();
        feed(&p, "t", &[(404, 20)]);
        assert!(p.skip("t").is_some());
        feed(&p, "t", &[(200, 40)]);
        assert_eq!(p.skip("t"), None);
    }
}
