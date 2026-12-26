//! Wall clock, and the few date conversions the proxy needs. Times are UNIX seconds.

use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub struct Clock {
    #[cfg(feature = "test-hooks")]
    frozen: std::sync::Mutex<Option<f64>>,
}

impl Clock {
    pub fn now(&self) -> f64 {
        #[cfg(feature = "test-hooks")]
        if let Some(t) = *crate::lock(&self.frozen) {
            return t;
        }
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
    }

    #[cfg(feature = "test-hooks")]
    pub fn freeze(&self, t: f64) {
        *crate::lock(&self.frozen) = Some(t);
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// ISO 8601 as registries write it: date, time, optional fraction, optional Z or offset (UTC without one). Anything
/// else is None, which the policy treats as too new.
pub fn parse_iso(raw: &str) -> Option<f64> {
    let b = raw.as_bytes();
    let num = |from: usize, len: usize| -> Option<i64> {
        let part = b.get(from..from + len)?;
        part.iter().try_fold(0i64, |n, c| c.is_ascii_digit().then(|| n * 10 + i64::from(c - b'0')))
    };
    let at = |i: usize| b.get(i).copied();
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, mi, s) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if at(4) != Some(b'-') || at(7) != Some(b'-') || !matches!(at(10), Some(b'T' | b' ')) {
        return None;
    }
    if at(13) != Some(b':') || at(16) != Some(b':') || h > 23 || mi > 59 || s > 59 || !(1..=12).contains(&mo) || y < 1 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    if civil_from_days(days) != (y, mo, d) {
        return None; // 30 February and friends
    }
    let mut i = 19;
    let mut fraction = 0.0;
    if at(i) == Some(b'.') {
        let digits = b[i + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        fraction = raw.get(i..i + 1 + digits)?.parse::<f64>().ok()?;
        i += 1 + digits;
    }
    let offset = match (at(i), b.len() - i) {
        (None, _) | (Some(b'Z'), 1) => 0,
        (Some(sign @ (b'+' | b'-')), 6) if at(i + 3) == Some(b':') => {
            let (oh, om) = (num(i + 1, 2)?, num(i + 4, 2)?);
            if oh > 23 || om > 59 {
                return None;
            }
            (oh * 3600 + om * 60) * if sign == b'-' { -1 } else { 1 }
        }
        _ => return None,
    };
    Some((days * 86_400 + h * 3600 + mi * 60 + s - offset) as f64 + fraction)
}

/// "2026-09-21T14:13:20Z"
pub fn iso(ts: f64) -> String {
    let t = ts.floor() as i64;
    let (y, m, d) = civil_from_days(t.div_euclid(86_400));
    let s = t.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_round_trip() {
        assert_eq!(parse_iso("2026-09-21T14:13:20Z"), Some(1_790_000_000.0));
        assert_eq!(parse_iso("2026-09-21T14:13:20.500000Z"), Some(1_790_000_000.5));
        assert_eq!(parse_iso("2026-09-21T16:13:20+02:00"), Some(1_790_000_000.0));
        assert_eq!(parse_iso("2026-09-21 14:13:20"), Some(1_790_000_000.0));
        assert_eq!(iso(1_790_000_000.9), "2026-09-21T14:13:20Z");
        assert_eq!(iso(951_782_400.0), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn iso_refuses() {
        for bad in [
            "",
            "2026",
            "2026-02-30T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-01T00:00:00Zx",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00+0200",
            "ä026-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_iso(bad), None, "{bad}");
        }
    }
}
