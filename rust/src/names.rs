//! Package-name validation and normalisation. Mirrors src/slowshield/names.py.

/// PEP 503: lower case, runs of "-_." collapsed into "-".
pub fn normalize_pypi(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut in_run = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !in_run {
                out.push('-');
            }
            in_run = true;
        } else {
            out.extend(c.to_lowercase());
            in_run = false;
        }
    }
    out
}

/// PEP 508 project names, as PyPI enforces them on upload.
pub fn is_valid_pypi(name: &str) -> bool {
    let b = name.as_bytes();
    let edge = |c: Option<&u8>| c.is_some_and(u8::is_ascii_alphanumeric);
    b.len() <= 200
        && edge(b.first())
        && edge(b.last())
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pypi() {
        assert_eq!(normalize_pypi("Foo._-Bar"), "foo-bar");
        assert!(is_valid_pypi("a") && is_valid_pypi("A.b_c-1"));
        for bad in ["", "_a", "a-", "a b", "a\n", "ä", &"a".repeat(201)] {
            assert!(!is_valid_pypi(bad), "{bad:?}");
        }
    }
}
