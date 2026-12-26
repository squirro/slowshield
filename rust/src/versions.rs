//! Version ordering and advisory ranges. Mirrors src/slowshield/versions.py; ecosystems are added as they are ported.
//!
//! Ranges use the comma-separated comparator form of the blocklist table, e.g. ">= 1.0.0, < 1.4.2". Every part must
//! hold.

use std::cmp::Ordering;
use std::str::FromStr;
use std::sync::LazyLock;

use pep440_rs::Version;
use regex::Regex;

use crate::Eco;

static SEMVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$",
    )
    .expect("valid pattern")
});
static COMPARATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(>=|<=|>|<|==|=|!=)?\s*(\S+)\s*$").expect("valid pattern"));

/// A decimal number of any length: compared by length, then digits (leading zeros are not allowed in SemVer cores).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Num(Box<str>);

impl Num {
    fn new(digits: &str) -> Self {
        let trimmed = digits.trim_start_matches('0');
        Num(if trimmed.is_empty() { "0" } else { trimmed }.into())
    }
}

impl Ord for Num {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.len().cmp(&other.0.len()).then_with(|| self.0.cmp(&other.0))
    }
}

impl PartialOrd for Num {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A prerelease identifier; numeric ones sort below the others.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ident {
    Number(Num),
    Text(Box<str>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    core: [Num; 3],
    pre: Vec<Ident>,
}

impl SemVer {
    pub fn parse(value: &str) -> Option<SemVer> {
        let m = SEMVER.captures(value.trim())?;
        let pre = m.get(4).map_or_else(Vec::new, |p| {
            p.as_str()
                .split('.')
                .map(|id| {
                    if id.bytes().all(|b| b.is_ascii_digit()) {
                        Ident::Number(Num::new(id))
                    } else {
                        Ident::Text(id.into())
                    }
                })
                .collect()
        });
        Some(SemVer { core: [Num::new(&m[1]), Num::new(&m[2]), Num::new(&m[3])], pre })
    }

    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core.cmp(&other.core).then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater, // a release sorts above its prereleases
            (false, true) => Ordering::Less,
            (false, false) => self.pre.cmp(&other.pre),
        })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn parse_pep440(value: &str) -> Option<Version> {
    Version::from_str(value.trim()).ok()
}

/// The string used for exact version matching (blocklist, exceptions).
pub fn canonical(eco: Eco, version: &str) -> String {
    match eco {
        // PEP 440: 1.0 and 1.0.0 are the same version, so an advisory for one names files called the other.
        Eco::Pypi => parse_pep440(version).map_or_else(
            || version.trim().to_owned(),
            |v| {
                let used = v.release().iter().rposition(|n| *n != 0).map_or(1, |last| last + 1);
                let release = v.release()[..used].to_vec();
                v.with_release(release).to_string()
            },
        ),
        Eco::Npm => {
            let v = version.trim();
            if SEMVER.is_match(v) { v.strip_prefix('v').unwrap_or(v).to_owned() } else { v.to_owned() }
        }
    }
}

fn compare(eco: Eco, a: &str, b: &str) -> Option<Ordering> {
    match eco {
        Eco::Pypi => Some(parse_pep440(a)?.cmp(&parse_pep440(b)?)),
        Eco::Npm => Some(SemVer::parse(a)?.cmp(&SemVer::parse(b)?)),
    }
}

/// True if the version satisfies every comparator in the spec. A malformed spec or version never matches.
pub fn in_range(eco: Eco, version: &str, spec: &str) -> bool {
    let mut any = false;
    for part in spec.split(',').filter(|p| !p.trim().is_empty()) {
        any = true;
        let Some(m) = COMPARATOR.captures(part) else {
            return false;
        };
        let op = m.get(1).map_or("=", |o| o.as_str());
        let bound = &m[2];
        if op == ">=" && (bound == "0" || bound == "0.0.0") {
            continue; // matches everything
        }
        let Some(order) = compare(eco, version, bound) else {
            if matches!(op, "=" | "==") && canonical(eco, version) == canonical(eco, bound) {
                continue;
            }
            return false;
        };
        let holds = match op {
            "=" | "==" => order.is_eq(),
            "!=" => order.is_ne(),
            ">" => order.is_gt(),
            ">=" => order.is_ge(),
            "<" => order.is_lt(),
            _ => order.is_le(),
        };
        if !holds {
            return false;
        }
    }
    any
}

/// None, "", ">= 0" and friends mean "all versions": a package-level block.
pub fn range_is_everything(spec: Option<&str>) -> bool {
    let Some(spec) = spec else { return true };
    spec.split(',')
        .map(|p| p.trim().replace(' ', ""))
        .filter(|p| !p.is_empty())
        .all(|p| matches!(p.as_str(), ">=0" | ">=0.0.0" | ">0" | "*"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_order() {
        // The example from semver.org, section 11.
        let sorted = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.2.0",
            "1.10.0",
            "99999999999999999999999.0.0",
        ];
        for pair in sorted.windows(2) {
            assert!(SemVer::parse(pair[0]).unwrap() < SemVer::parse(pair[1]).unwrap(), "{pair:?}");
        }
        assert!(SemVer::parse("1.0").is_none());
        assert!(SemVer::parse("01.0.0").is_none());
    }

    #[test]
    fn ranges() {
        assert!(in_range(Eco::Npm, "1.3.9", ">= 1.0.0, < 1.4.2"));
        assert!(!in_range(Eco::Npm, "1.4.2", ">= 1.0.0, < 1.4.2"));
        assert!(in_range(Eco::Pypi, "1.0", "= 1.0.0"));
        assert!(in_range(Eco::Pypi, "2.0", ">= 0, < 3"));
        assert!(!in_range(Eco::Pypi, "not-a-version", "< 3"));
        assert!(in_range(Eco::Pypi, "odd", "= odd"));
        assert!(!in_range(Eco::Npm, "1.0.0", ""));
        assert!(!in_range(Eco::Npm, "1.0.0", ">= 1.0.0, garbage here"));
    }

    #[test]
    fn everything() {
        for spec in [None, Some(""), Some(">= 0"), Some(">=0.0.0"), Some("*")] {
            assert!(range_is_everything(spec));
        }
        assert!(!range_is_everything(Some(">= 0, < 2")));
    }

    #[test]
    fn canonical_forms() {
        assert_eq!(canonical(Eco::Pypi, "1.0-RC1"), "1rc1");
        assert_eq!(canonical(Eco::Pypi, "1.0"), canonical(Eco::Pypi, "v1.0.0"));
        assert_ne!(canonical(Eco::Pypi, "1.0"), canonical(Eco::Pypi, "1.0.1"));
        assert_eq!(canonical(Eco::Pypi, "0.0"), "0");
        assert_eq!(canonical(Eco::Pypi, " odd "), "odd");
        assert_eq!(canonical(Eco::Npm, "v1.2.3"), "1.2.3");
        assert_eq!(canonical(Eco::Npm, "vnext"), "vnext");
    }
}
