//! The release-age policy: pure functions, no I/O. Mirrors src/slowshield/policy.py.
//!
//! 1. Blocked candidates are never served, not even when failing open.
//! 2. Candidates at least the delay old are served.
//! 3. If no unblocked candidate is old enough and fail-open is on, every unblocked one is served.
//! 4. A candidate without a known publish time counts as too new.

pub const DAY: f64 = 86400.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Held,
    Blocked,
}

#[derive(Debug)]
pub struct Evaluation {
    pub verdicts: Vec<Verdict>, // one per candidate, in order
    pub fail_open: bool,
    pub next_change: f64, // when the next held candidate comes of age
}

pub struct Candidate {
    pub published: Option<f64>,
    pub delay_days: f64,
    pub blocked: bool,
}

pub fn is_old_enough(published: Option<f64>, delay_days: f64, now: f64) -> bool {
    if delay_days <= 0.0 {
        return published.is_none_or(|p| p <= now);
    }
    published.is_some_and(|p| now - p >= delay_days * DAY)
}

/// Seconds until the candidate may be served, None without a publish time.
pub fn retry_after(published: Option<f64>, delay_days: f64, now: f64) -> Option<i64> {
    published.map(|p| (p + delay_days * DAY - now).ceil().max(0.0) as i64)
}

pub fn evaluate(candidates: impl Iterator<Item = Candidate>, now: f64, fail_open: bool) -> Evaluation {
    let mut ev = Evaluation { verdicts: Vec::new(), fail_open: false, next_change: f64::INFINITY };
    let (mut allowed, mut held) = (false, false);
    for c in candidates {
        ev.verdicts.push(if c.blocked {
            Verdict::Blocked
        } else if is_old_enough(c.published, c.delay_days, now) {
            allowed = true;
            Verdict::Allowed
        } else {
            held = true;
            if let Some(p) = c.published {
                ev.next_change = ev.next_change.min(p + c.delay_days * DAY);
            }
            Verdict::Held
        });
    }
    if !allowed && held && fail_open {
        ev.fail_open = true;
        for v in ev.verdicts.iter_mut().filter(|v| **v == Verdict::Held) {
            *v = Verdict::Allowed;
        }
    }
    ev
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_790_000_000.0;

    fn run(items: &[(Option<f64>, bool)], fail_open: bool) -> Evaluation {
        let c = items.iter().map(|&(age, blocked)| Candidate {
            published: age.map(|a| NOW - a * DAY),
            delay_days: 7.0,
            blocked,
        });
        evaluate(c, NOW, fail_open)
    }

    #[test]
    fn old_new_blocked_unknown() {
        let ev = run(&[(Some(8.0), false), (Some(6.0), false), (Some(30.0), true), (None, false)], true);
        assert_eq!(ev.verdicts, [Verdict::Allowed, Verdict::Held, Verdict::Blocked, Verdict::Held]);
        assert!(!ev.fail_open);
        assert_eq!(ev.next_change, NOW + DAY);
    }

    #[test]
    fn exactly_the_delay_is_old_enough() {
        assert_eq!(run(&[(Some(7.0), false)], false).verdicts, [Verdict::Allowed]);
    }

    #[test]
    fn fail_open_never_serves_blocked() {
        let ev = run(&[(Some(1.0), false), (Some(1.0), true)], true);
        assert!(ev.fail_open);
        assert_eq!(ev.verdicts, [Verdict::Allowed, Verdict::Blocked]);
        assert_eq!(run(&[(Some(1.0), false)], false).verdicts, [Verdict::Held]);
        assert!(!run(&[(Some(1.0), true)], true).fail_open);
    }
}
