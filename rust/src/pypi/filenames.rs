//! File names to (normalised project, version). Mirrors src/slowshield/ecosystems/pypi/filenames.py.

use std::sync::{Arc, LazyLock};

use regex::Regex;

use crate::names::normalize_pypi;
use crate::versions::parse_pep440;

const ARCHIVES: [&str; 2] = [".tar.gz", ".zip"];
const LEGACY: [&str; 9] = [".tar.bz2", ".tar.xz", ".tgz", ".tar", ".egg", ".exe", ".msi", ".rpm", ".dmg"];
static EGG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.+?)-([^-]+?)(-py[0-9]+(\.[0-9]+)?)?(-.+)?\.egg$").expect("valid pattern"));
static PACKAGES_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/packages/([0-9a-f]{2})/([0-9a-f]{2})/([0-9a-f]{60})/([A-Za-z0-9][A-Za-z0-9._+!~-]{0,250})$")
        .expect("valid pattern")
});

/// The BLAKE2b-256 (hex) and file name in "/packages/<2>/<2>/<60>/<filename>".
pub fn split_path(path: &str) -> Option<(String, &str)> {
    let m = PACKAGES_PATH.captures(path)?;
    Some((format!("{}{}{}", &m[1], &m[2], &m[3]), m.get(4)?.as_str()))
}

/// Without the index, or None when that leaves the name ambiguous.
fn exact(filename: &str) -> Option<(String, String)> {
    if let Some(stem) = filename.strip_suffix(".whl") {
        let parts: Vec<&str> = stem.split('-').collect();
        let good = matches!(parts.len(), 5 | 6) && parse_pep440(parts[1]).is_some();
        return good.then(|| (normalize_pypi(parts[0]), parts[1].to_owned()));
    }
    if let Some(stem) = ARCHIVES.iter().find_map(|ext| filename.strip_suffix(ext)) {
        let (name, version) = stem.rsplit_once('-')?;
        return (!name.is_empty() && parse_pep440(version).is_some())
            .then(|| (normalize_pypi(name), version.to_owned()));
    }
    let m = EGG.captures(filename)?;
    Some((normalize_pypi(&m[1]), m[2].to_owned()))
}

/// "index" (the project and its versions) resolves the legacy names whose dashes are ambiguous.
pub fn parse(filename: &str, index: Option<(&str, &[Arc<str>])>) -> (Option<String>, Option<String>) {
    if let Some((name, version)) = exact(filename) {
        return (Some(name), Some(version));
    }
    if filename.ends_with(".whl") {
        return (None, None); // the wheel naming rules are strict: never guess
    }
    let stem = ARCHIVES.iter().chain(&LEGACY).find_map(|ext| filename.strip_suffix(ext)).unwrap_or(filename);
    if let Some((project, versions)) = index {
        let project = normalize_pypi(project);
        let norm = normalize_pypi(stem);
        if let Some(rest) = norm.strip_prefix(&project).and_then(|r| r.strip_prefix('-')) {
            let mut longest_first: Vec<&Arc<str>> = versions.iter().collect();
            longest_first.sort_by_key(|v| std::cmp::Reverse(v.len()));
            for v in longest_first {
                if rest.strip_prefix(&normalize_pypi(v)).is_some_and(|r| r.is_empty() || r.starts_with('-')) {
                    return (Some(project), Some(v.to_string()));
                }
            }
        }
    }
    match stem.rsplit_once('-') {
        Some((name, version)) => (Some(normalize_pypi(name)), Some(version.to_owned()).filter(|v| !v.is_empty())),
        None => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let p = |f| {
            let (n, v) = parse(f, None);
            (n.unwrap_or_default(), v.unwrap_or_default())
        };
        let is = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        assert_eq!(p("Foo_Bar-1.0-py3-none-any.whl"), is("foo-bar", "1.0"));
        assert_eq!(p("foo-1.0-1-py3-none-any.whl"), is("foo", "1.0"));
        assert_eq!(p("foo-bar-1.0.tar.gz"), is("foo-bar", "1.0"));
        assert_eq!(p("foo-1.0-py2.7.egg"), is("foo", "1.0"));
        assert_eq!(p("foo-1.0.win32.exe"), is("foo", "1.0.win32"));
        assert_eq!(p("foo-1.0-any.whl"), is("", ""));
        assert_eq!(p("foo-notaversion-py3-none-any.whl"), is("", ""));
        let known: Vec<Arc<str>> = vec!["1.0".into(), "1.0-beta-2".into()];
        let (n, v) = parse("my-pkg-1.0-beta-2-src.tar.bz2", Some(("my.pkg", &known)));
        assert_eq!((n.as_deref(), v.as_deref()), (Some("my-pkg"), Some("1.0-beta-2")));
    }

    #[test]
    fn paths() {
        let good = format!("/packages/ab/cd/{}/foo-1.0+local.tar.gz", "e".repeat(60));
        assert_eq!(split_path(&good).unwrap(), (format!("abcd{}", "e".repeat(60)), "foo-1.0+local.tar.gz"));
        for bad in
            ["/packages/../../etc/passwd", "/packages/ab/cd/ef/foo.whl", &format!("{good}\n"), &format!("{good}/x")]
        {
            assert!(split_path(bad).is_none(), "{bad}");
        }
    }
}
