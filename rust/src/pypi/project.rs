//! PEP 691 project documents: parsing, and rendering the filtered index. Mirrors project.py and render.py in
//! src/slowshield/ecosystems/pypi/.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::sync::Arc;

use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;

use super::filenames;
use crate::clock::parse_iso;
use crate::integrity::{hex, unhex32};

pub const JSON_V1: &str = "application/vnd.pypi.simple.v1+json";
pub const HTML_V1: &str = "application/vnd.pypi.simple.v1+html";
const SUPPORTED_API: (u32, u32) = (1, 4);

#[derive(Deserialize)]
struct Doc<'a> {
    #[serde(borrow)]
    files: Option<Vec<&'a RawValue>>, // read one at a time, to hold only one file's strings twice
    meta: Option<DocMeta>,
    versions: Option<Vec<Arc<str>>>,
    #[serde(rename = "project-status")]
    status: Option<Value>,
}

#[derive(Deserialize)]
struct DocMeta {
    #[serde(rename = "api-version")]
    api_version: Option<String>,
}

#[derive(Deserialize)]
struct DocFile<'a> {
    #[serde(borrow)]
    filename: Cow<'a, str>,
    #[serde(borrow)]
    url: Cow<'a, str>,
    #[serde(default)]
    hashes: DocHashes,
    #[serde(rename = "requires-python")]
    requires_python: Option<String>,
    size: Option<u64>,
    #[serde(rename = "upload-time")]
    upload_time: Option<Box<str>>,
    #[serde(default)]
    yanked: Yanked,
    #[serde(rename = "core-metadata")]
    core_metadata: Option<CoreMetadata>,
    #[serde(rename = "dist-info-metadata")]
    dist_info_metadata: Option<CoreMetadata>,
    #[serde(rename = "data-dist-info-metadata")]
    data_dist_info_metadata: Option<CoreMetadata>,
    provenance: Option<Box<str>>,
}

#[derive(Default, Deserialize)]
struct DocHashes {
    sha256: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum Yanked {
    Flag(bool),
    Reason(Box<str>),
}

impl Default for Yanked {
    fn default() -> Self {
        Yanked::Flag(false)
    }
}

impl Yanked {
    pub fn is_yanked(&self) -> bool {
        match self {
            Yanked::Flag(f) => *f,
            Yanked::Reason(r) => !r.is_empty(),
        }
    }
}

/// The PEP 658 ".metadata" file: its hashes, or only that there is one.
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum CoreMetadata {
    Flag(bool),
    Hashes(Box<serde_json::Map<String, Value>>),
}

impl CoreMetadata {
    pub fn sha256(&self) -> Option<&str> {
        match self {
            CoreMetadata::Flag(_) => None,
            CoreMetadata::Hashes(h) => h.get("sha256")?.as_str(),
        }
    }

    fn available(&self) -> bool {
        match self {
            CoreMetadata::Flag(f) => *f,
            CoreMetadata::Hashes(h) => !h.is_empty(),
        }
    }
}

#[derive(Debug)]
pub struct PyFile {
    pub filename: Box<str>,
    pub blake2b_256: [u8; 32], // also its path
    pub sha256: Option<[u8; 32]>,
    pub size: Option<u64>,
    pub uploaded: Option<f64>,
    uploaded_text: Option<Box<str>>,
    pub yanked: Yanked,
    requires_python: Option<Arc<str>>,
    pub core_metadata: Option<CoreMetadata>,
    provenance: Option<Box<str>>,
    pub version: Option<Arc<str>>,
}

impl PyFile {
    pub fn path(&self) -> String {
        let h = hex(&self.blake2b_256);
        format!("/packages/{}/{}/{}/{}", &h[..2], &h[2..4], &h[4..], self.filename)
    }
}

#[derive(Debug)]
pub struct Project {
    pub name: String, // normalised
    pub files: Vec<PyFile>,
    versions: Vec<Arc<str>>,
    api_version: (u32, u32),
    status: Option<Value>,
    /// Hash of the upstream bytes.
    pub content_id: String,
}

/// Repeated strings (versions, Python requirements) once each.
#[derive(Default)]
struct Shared(HashSet<Arc<str>>);

impl Shared {
    fn get(&mut self, s: &str) -> Arc<str> {
        if let Some(a) = self.0.get(s) {
            return a.clone();
        }
        let a: Arc<str> = s.into();
        self.0.insert(a.clone());
        a
    }
}

impl Project {
    /// Files not served from "files_url", or without a usable path, are left out.
    pub fn parse(raw: &[u8], name: &str, base_url: &str, files_url: &str) -> Result<Project, String> {
        let bad = |e: serde_json::Error| format!("invalid project document: {e}");
        let doc: Doc = serde_json::from_slice(raw).map_err(bad)?;
        let base = Url::parse(base_url).map_err(|e| e.to_string())?;
        let prefix = files_url.trim_end_matches('/');
        let mut versions = doc.versions.unwrap_or_default();
        let mut shared = Shared::default();
        shared.0.extend(versions.iter().cloned());

        let listed = doc.files.unwrap_or_default();
        let mut files = Vec::with_capacity(listed.len());
        for raw_file in listed {
            let f: DocFile = serde_json::from_str(raw_file.get()).map_err(bad)?;
            let url: Cow<str> = if f.url.starts_with("https://") || f.url.starts_with("http://") {
                f.url
            } else {
                base.join(&f.url).map_err(|e| e.to_string())?.to_string().into()
            };
            let clean = url.split(['#', '?']).next().unwrap_or_default();
            let Some((blake, in_path)) = clean.strip_prefix(prefix).and_then(filenames::split_path) else {
                continue;
            };
            let Some(blake2b_256) = unhex32(&blake).filter(|_| in_path == f.filename) else {
                continue;
            };
            let sha256 = match f.hashes.sha256.filter(|h| !h.is_empty()) {
                None => None,
                Some(h) => match unhex32(&h) {
                    Some(d) => Some(d),
                    None => continue, // a digest that can't match anything
                },
            };
            let (_, version) = filenames::parse(&f.filename, Some((name, &versions)));
            files.push(PyFile {
                blake2b_256,
                sha256,
                size: f.size,
                uploaded: f.upload_time.as_deref().and_then(parse_iso),
                uploaded_text: f.upload_time,
                yanked: f.yanked,
                requires_python: f.requires_python.map(|r| shared.get(&r)),
                core_metadata: f
                    .core_metadata
                    .or(f.dist_info_metadata)
                    .or(f.data_dist_info_metadata)
                    .filter(CoreMetadata::available),
                provenance: f.provenance.filter(|p| !p.is_empty()),
                version: version.map(|v| shared.get(&v)),
                filename: f.filename.into(),
            });
        }
        files.shrink_to_fit();
        if versions.is_empty() {
            let mut seen = HashSet::new();
            versions = files.iter().filter_map(|f| f.version.clone()).filter(|v| seen.insert(v.clone())).collect();
        }
        let content_id = blake2b_simd::Params::new().hash_length(12).hash(raw).to_hex().to_string();
        let api = doc.meta.and_then(|m| m.api_version).unwrap_or_default();
        Ok(Project {
            name: name.to_owned(),
            files,
            versions,
            api_version: api_version(&api),
            status: doc.status,
            content_id,
        })
    }

    pub fn file(&self, filename: &str) -> Option<(usize, &PyFile)> {
        self.files.iter().enumerate().rev().find(|(_, f)| *f.filename == *filename)
    }

    /// Roughly what it takes in memory.
    pub fn weight(&self) -> usize {
        let len = |s: &Option<Box<str>>| s.as_ref().map_or(0, |s| s.len());
        let files: usize = self
            .files
            .iter()
            .map(|f| {
                let metadata =
                    if let Some(CoreMetadata::Hashes(h)) = &f.core_metadata { 100 + 200 * h.len() } else { 0 };
                size_of::<PyFile>() + f.filename.len() + len(&f.uploaded_text) + len(&f.provenance) + metadata + 32
            })
            .sum();
        files + self.versions.len() * 48 + 1024
    }

    /// Each version with its first upload, and whether all its files are yanked.
    pub fn catalog(&self) -> Vec<(String, Option<f64>, bool)> {
        let mut order = vec![];
        let mut seen: HashMap<&Arc<str>, (Option<f64>, bool)> = HashMap::new();
        for f in &self.files {
            let Some(v) = &f.version else { continue };
            let (first, yanked) = seen.entry(v).or_insert_with(|| {
                order.push(v);
                (None, true)
            });
            *first = match (*first, f.uploaded) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            *yanked &= f.yanked.is_yanked();
        }
        order.iter().map(|v| (v.to_string(), seen[v].0, seen[v].1)).collect()
    }

    fn api(&self) -> (u32, u32) {
        self.api_version.min(SUPPORTED_API)
    }

    /// The index with only the files "allowed" says yes to (by position).
    pub fn render_json(&self, allowed: &dyn Fn(usize) -> bool, out: &mut impl Write) -> io::Result<()> {
        let (major, minor) = self.api();
        let kept = || self.files.iter().enumerate().filter(|(i, _)| allowed(*i)).map(|(_, f)| f);
        let with_files: HashSet<&Arc<str>> = kept().filter_map(|f| f.version.as_ref()).collect();
        let versions: Vec<&str> = self.versions.iter().filter(|v| with_files.contains(v)).map(|v| &**v).collect();
        write!(out, r#"{{"meta":{{"api-version":"{major}.{minor}"}},"name":"#)?;
        serde_json::to_writer(&mut *out, &self.name)?;
        if let Some(status) = self.status.as_ref().filter(|_| self.api() >= (1, 4)) {
            out.write_all(br#","project-status":"#)?;
            serde_json::to_writer(&mut *out, status)?;
        }
        out.write_all(br#","versions":"#)?;
        serde_json::to_writer(&mut *out, &versions)?;
        out.write_all(br#","files":["#)?;
        for (n, f) in kept().enumerate() {
            if n > 0 {
                out.write_all(b",")?;
            }
            serde_json::to_writer(&mut *out, &JsonFile::from(f))?;
        }
        out.write_all(b"]}")
    }

    pub fn render_html(&self, allowed: &dyn Fn(usize) -> bool, out: &mut impl Write) -> io::Result<()> {
        let (major, minor) = self.api();
        let name = escape(&self.name);
        write!(
            out,
            "<!DOCTYPE html>\n<html>\n<head>\n<meta name=\"pypi:repository-version\" content=\"{major}.{minor}\">\n"
        )?;
        if let Some(status) = self.status.as_ref().and_then(|s| s.get("status")).and_then(Value::as_str) {
            writeln!(out, "<meta name=\"pypi:project-status\" content=\"{}\">", escape(status))?;
        }
        writeln!(out, "<title>Links for {name}</title>\n</head>\n<body>\n<h1>Links for {name}</h1>")?;
        for (_, f) in self.files.iter().enumerate().filter(|(i, _)| allowed(*i)) {
            write!(out, "<a href=\"../..{}", escape(&f.path()))?;
            if let Some(sha) = &f.sha256 {
                write!(out, "#sha256={}", hex(sha))?;
            }
            out.write_all(b"\"")?;
            if let Some(r) = f.requires_python.as_deref().filter(|r| !r.is_empty()) {
                write!(out, " data-requires-python=\"{}\"", escape(r))?;
            }
            if let Some(m) = &f.core_metadata {
                let value = m.sha256().map_or_else(|| "true".to_owned(), |sha| escape(&format!("sha256={sha}")));
                write!(out, " data-core-metadata=\"{value}\" data-dist-info-metadata=\"{value}\"")?;
            }
            if f.yanked.is_yanked() {
                let reason = if let Yanked::Reason(r) = &f.yanked { escape(r) } else { String::new() };
                write!(out, " data-yanked=\"{reason}\"")?;
            }
            if let Some(p) = &f.provenance {
                write!(out, " data-provenance=\"{}\"", escape(p))?;
            }
            writeln!(out, ">{}</a><br>", escape(&f.filename))?;
        }
        out.write_all(b"</body>\n</html>\n")
    }
}

#[derive(Serialize)]
struct JsonFile<'a> {
    filename: &'a str,
    url: String,
    hashes: JsonHashes,
    #[serde(rename = "requires-python", skip_serializing_if = "Option::is_none")]
    requires_python: Option<&'a str>,
    #[serde(rename = "core-metadata", skip_serializing_if = "Option::is_none")]
    core_metadata: Option<&'a CoreMetadata>,
    // PEP 714: never under the old "dist-info-metadata" key, whose dict value crashes pip 22.3 to 23.1. PyPI repeats it
    // under this one, which they ignore.
    #[serde(rename = "data-dist-info-metadata", skip_serializing_if = "Option::is_none")]
    data_dist_info_metadata: Option<&'a CoreMetadata>,
    yanked: &'a Yanked,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(rename = "upload-time", skip_serializing_if = "Option::is_none")]
    upload_time: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<&'a str>,
}

#[derive(Serialize)]
struct JsonHashes {
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

impl<'a> From<&'a PyFile> for JsonFile<'a> {
    fn from(f: &'a PyFile) -> Self {
        JsonFile {
            filename: &f.filename,
            url: format!("../..{}", f.path()),
            hashes: JsonHashes { sha256: f.sha256.as_ref().map(|d| hex(d)) },
            requires_python: f.requires_python.as_deref(),
            core_metadata: f.core_metadata.as_ref(),
            data_dist_info_metadata: f.core_metadata.as_ref(),
            yanked: if f.yanked.is_yanked() { &f.yanked } else { &Yanked::Flag(false) },
            size: f.size,
            upload_time: f.uploaded_text.as_deref(),
            provenance: f.provenance.as_deref(),
        }
    }
}

fn api_version(raw: &str) -> (u32, u32) {
    let (major, minor) = raw.split_once('.').unwrap_or((raw, "0"));
    match (major.parse(), minor.parse()) {
        (Ok(a), Ok(b)) => (a, b),
        _ => (1, 0),
    }
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// SlowShield doesn't mirror the list of all projects; resolvers don't need it.
pub fn render_root(json: bool) -> &'static str {
    if json {
        r#"{"meta":{"api-version":"1.1"},"projects":[]}"#
    } else {
        "<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\">\
         <title>Simple index</title></head><body></body></html>\n"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(files: &str) -> Result<Project, String> {
        let raw = format!(r#"{{"meta":{{"api-version":"1.9"}},"name":"x","versions":["1.0"],"files":[{files}]}}"#);
        Project::parse(raw.as_bytes(), "x", "https://pypi.example/simple/x/", "https://files.example")
    }

    fn file(host: &str, extra: &str) -> String {
        let path = format!("packages/aa/bb/{}/x-1.0.tar.gz", "c".repeat(60));
        format!(r#"{{"filename":"x-1.0.tar.gz","url":"{host}/{path}","hashes":{{}}{extra}}}"#)
    }

    #[test]
    fn parse_and_render() {
        let p = doc(&file(
            "https://files.example",
            r#","yanked":"<why> & \"how\"","core-metadata":{"sha256":"ab"},"upload-time":"2026-01-01T00:00:00Z","size":3"#,
        ))
        .unwrap();
        assert_eq!(p.files.len(), 1);
        assert!(p.files[0].uploaded.is_some());
        let mut json = vec![];
        p.render_json(&|_| true, &mut json).unwrap();
        let v: Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(v["meta"]["api-version"], "1.4");
        assert_eq!(v["files"][0]["core-metadata"]["sha256"], "ab");
        assert_eq!(v["files"][0]["yanked"], "<why> & \"how\"");
        assert!(v["files"][0].get("dist-info-metadata").is_none());
        let mut html = vec![];
        p.render_html(&|_| true, &mut html).unwrap();
        let html = String::from_utf8(html).unwrap();
        assert!(html.contains("data-yanked=\"&lt;why&gt; &amp; &quot;how&quot;\""), "{html}");
        let mut none = vec![];
        p.render_json(&|_| false, &mut none).unwrap();
        let v: Value = serde_json::from_slice(&none).unwrap();
        assert_eq!((v["files"].as_array().unwrap().len(), v["versions"].as_array().unwrap().len()), (0, 0));
    }

    #[test]
    fn leaves_out_what_it_cannot_serve() {
        assert!(doc(&file("https://elsewhere.example", "")).unwrap().files.is_empty());
        assert!(doc(&file("https://files.example.evil", "")).unwrap().files.is_empty());
        let bad_digest = file("https://files.example", "").replace(r#""hashes":{}"#, r#""hashes":{"sha256":"zz"}"#);
        assert!(doc(&bad_digest).unwrap().files.is_empty());
        assert!(doc(&file("https://files.example", "")).unwrap().files[0].uploaded.is_none());
        assert!(doc("{}").is_err());
    }
}
