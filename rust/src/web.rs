//! Shared HTTP pieces: response bodies, JSON errors, content negotiation, client address, ranges.

use std::fs::File;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::FileExt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http_body::{Frame, SizeHint};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, spawn_blocking};

use crate::config::Loaded;
use crate::documents::Blob;

pub type Reply = Response<Body>;

/// Files are read and sent in pieces of this size, so a slow client holds one piece, not a document.
const PIECE: u64 = 64 << 10;

pub enum Body {
    Full(Bytes),
    File(FileBody),
    /// Chunks from a download task. An error breaks the connection, so the client can't take the file for complete.
    Stream(Option<Bytes>, mpsc::Receiver<io::Result<Bytes>>),
}

pub struct FileBody {
    file: Arc<File>,
    offset: u64,
    left: u64,
    reading: Option<JoinHandle<io::Result<Bytes>>>,
}

impl Body {
    pub fn empty() -> Self {
        Body::Full(Bytes::new())
    }

    pub fn file(file: Arc<File>, offset: u64, len: u64) -> Self {
        Body::File(FileBody { file, offset, left: len, reading: None })
    }
}

/// The piece, if the kernel has all of it in memory: then reading takes less time than handing it to another thread.
#[cfg(target_os = "linux")]
fn read_cached(file: &File, offset: u64, len: usize) -> Option<Bytes> {
    use rustix::io::{ReadWriteFlags, preadv2};
    let mut buf = vec![0; len];
    let read = preadv2(file, &mut [io::IoSliceMut::new(&mut buf)], offset, ReadWriteFlags::NOWAIT);
    (read == Ok(len)).then(|| buf.into())
}

#[cfg(not(target_os = "linux"))]
fn read_cached(_: &File, _: u64, _: usize) -> Option<Bytes> {
    None
}

impl From<Blob> for Body {
    fn from(blob: Blob) -> Self {
        match blob {
            Blob::Memory(b) => Body::Full(b),
            Blob::File(f, len) => Body::file(f, 0, len),
        }
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        match self.get_mut() {
            Body::Full(b) if b.is_empty() => Poll::Ready(None),
            Body::Full(b) => Poll::Ready(Some(Ok(Frame::data(std::mem::take(b))))),
            Body::Stream(first, rx) => match first.take() {
                Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
                None => rx.poll_recv(cx).map(|item| item.map(|chunk| chunk.map(Frame::data))),
            },
            Body::File(f) => {
                if f.left == 0 {
                    return Poll::Ready(None);
                }
                let (offset, len) = (f.offset, f.left.min(PIECE) as usize);
                let ready = if f.reading.is_none() { read_cached(&f.file, offset, len) } else { None };
                let piece = match ready {
                    Some(piece) => Ok(piece),
                    None => {
                        let task = f.reading.get_or_insert_with(|| {
                            let file = f.file.clone();
                            spawn_blocking(move || {
                                let mut buf = vec![0; len];
                                file.read_exact_at(&mut buf, offset)?;
                                Ok(buf.into())
                            })
                        });
                        let read = ready!(Pin::new(task).poll(cx));
                        f.reading = None;
                        read.map_err(io::Error::other).flatten()
                    }
                };
                f.offset += len as u64;
                f.left -= len as u64;
                Poll::Ready(Some(piece.map(Frame::data)))
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Body::Full(b) => SizeHint::with_exact(b.len() as u64),
            Body::File(f) => SizeHint::with_exact(f.left),
            Body::Stream(..) => SizeHint::default(),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Body::Full(b) => b.is_empty(),
            Body::File(f) => f.left == 0,
            Body::Stream(..) => false,
        }
    }
}

// ---- responses ---------------------------------------------------------------------------------------------------

pub fn reply(status: StatusCode, body: impl Into<Body>, headers: &[(HeaderName, &str)]) -> Reply {
    let mut r = Response::new(body.into());
    *r.status_mut() = status;
    for (name, value) in headers {
        set(&mut r, name.clone(), value);
    }
    r
}

impl From<Bytes> for Body {
    fn from(b: Bytes) -> Self {
        Body::Full(b)
    }
}

/// Set a header. A value that can't be one (control characters from upstream data) is left out.
pub fn set(r: &mut Reply, name: HeaderName, value: &str) {
    if let Ok(v) = HeaderValue::from_bytes(value.as_bytes()) {
        r.headers_mut().insert(name, v);
    }
}

/// {"error": code, ...fields}, without the null ones.
pub fn error(status: StatusCode, code: &str, fields: Value) -> Reply {
    let mut body = Map::new();
    body.insert("error".into(), code.into());
    if let Value::Object(f) = fields {
        body.extend(f.into_iter().filter(|(_, v)| !v.is_null()));
    }
    let headers = [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")];
    reply(status, Bytes::from(Value::Object(body).to_string()), &headers)
}

pub fn not_found() -> Reply {
    error(StatusCode::NOT_FOUND, "not_found", Value::Null)
}

pub fn upstream_error(detail: &str) -> Reply {
    error(StatusCode::BAD_GATEWAY, "upstream_error", json!({"detail": detail}))
}

/// Too much going on for the memory this instance may use: package managers retry.
pub fn overloaded() -> Reply {
    let mut r =
        error(StatusCode::SERVICE_UNAVAILABLE, "overloaded", json!({"detail": "too many large documents at once"}));
    set(&mut r, header::RETRY_AFTER, "5");
    r
}

pub fn redirect(location: &str) -> Reply {
    reply(StatusCode::MOVED_PERMANENTLY, Bytes::new(), &[(header::LOCATION, location)])
}

// ---- requests ----------------------------------------------------------------------------------------------------

pub fn header_str(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    headers.get(name)?.to_str().ok()
}

/// The peer, or behind a trusted proxy the right-most X-Forwarded-For hop that isn't one.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, cfg: &Loaded) -> IpAddr {
    let peer = peer.to_canonical();
    if !cfg.is_trusted(peer) {
        return peer;
    }
    let hops: Vec<&str> = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').map(str::trim).filter(|h| !h.is_empty()).collect())
        .unwrap_or_default();
    let parse = |hop: &str| hop.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    for hop in hops.iter().rev() {
        match parse(hop) {
            Some(ip) if cfg.is_trusted(ip) => {}
            other => return other.unwrap_or(peer),
        }
    }
    hops.first().and_then(|h| parse(h)).unwrap_or(peer)
}

/// The best of "offered" for an Accept header; ties go to the first offered, no match to the first one too.
pub fn preferred<'a>(accept: Option<&str>, offered: &[&'a str]) -> &'a str {
    let Some(accept) = accept.filter(|a| !a.is_empty()) else {
        return offered[0];
    };
    let entries: Vec<(String, f32)> = accept
        .split(',')
        .map(|raw| {
            let mut parts = raw.split(';').map(str::trim);
            let kind = parts.next().unwrap_or_default().to_lowercase();
            let q = parts.filter_map(|p| p.strip_prefix("q=")).next_back().map_or(1.0, |q| q.parse().unwrap_or(0.0));
            (kind, q)
        })
        .collect();
    let (mut best, mut best_q) = (offered[0], 0.0);
    for candidate in offered {
        let (mut q, mut specificity) = (0.0, 0);
        for (kind, kq) in &entries {
            let s = if kind == candidate {
                3
            } else if kind == "*/*" {
                1
            } else if kind
                .strip_suffix('*')
                .is_some_and(|prefix| prefix.ends_with('/') && candidate.starts_with(prefix))
            {
                2
            } else {
                continue;
            };
            if s > specificity {
                (q, specificity) = (*kq, s);
            }
        }
        if q > best_q {
            (best, best_q) = (*candidate, q);
        }
    }
    best
}

pub enum Range {
    Whole,
    Part(u64, u64), // offset, length
    Unsatisfiable,
}

/// A single "bytes=" range. Anything else, several ranges included, gets the whole file, which HTTP allows.
pub fn range(headers: &HeaderMap, etag: &str, size: u64) -> Range {
    if header_str(headers, header::IF_RANGE).is_some_and(|v| v != etag) {
        return Range::Whole;
    }
    let spec = header_str(headers, header::RANGE).and_then(|v| v.trim().strip_prefix("bytes="));
    let Some((from, to)) = spec.and_then(|s| s.split_once('-')) else {
        return Range::Whole;
    };
    let number = |s: &str| s.trim().parse::<u64>().ok();
    let (start, end) = match (number(from), number(to)) {
        (Some(a), Some(b)) if a <= b => (a, b.min(size.saturating_sub(1))),
        (Some(a), None) if to.trim().is_empty() => (a, size.saturating_sub(1)),
        (None, Some(n)) if from.trim().is_empty() && n > 0 => (size.saturating_sub(n), size.saturating_sub(1)),
        _ => return Range::Whole,
    };
    if start >= size { Range::Unsatisfiable } else { Range::Part(start, end - start + 1) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation() {
        const J: &str = "application/vnd.pypi.simple.v1+json";
        const H: &str = "application/vnd.pypi.simple.v1+html";
        let pick = |a| preferred(Some(a), &["text/html", H, J]);
        assert_eq!(
            pick("application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01"),
            J
        );
        assert_eq!(pick("*/*"), "text/html");
        assert_eq!(pick("application/*"), H);
        assert_eq!(pick("image/png"), "text/html");
        assert_eq!(pick("text/html;q=0, */*;q=0.5"), H);
        assert_eq!(preferred(None, &["text/html", J]), "text/html");
    }

    #[test]
    fn ranges() {
        let check = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(header::RANGE, HeaderValue::from_static(v));
            match range(&h, "\"e\"", 100) {
                Range::Whole => (0, 0),
                Range::Part(a, n) => (a, n),
                Range::Unsatisfiable => (999, 999),
            }
        };
        assert_eq!(check("bytes=0-9"), (0, 10));
        assert_eq!(check("bytes=90-"), (90, 10));
        assert_eq!(check("bytes=-5"), (95, 5));
        assert_eq!(check("bytes=-500"), (0, 100));
        assert_eq!(check("bytes=50-1000"), (50, 50));
        assert_eq!(check("bytes=100-"), (999, 999));
        assert_eq!(check("bytes=0-1,5-6"), (0, 0));
        assert_eq!(check("bytes=9-1"), (0, 0));
        assert_eq!(check("items=0-1"), (0, 0));
    }

    #[test]
    fn client_address() {
        let cfg = crate::config::parse("trusted_proxies = [\"10.0.0.0/8\"]", None, &|_| None).unwrap();
        let ip = |peer: &str, xff: Option<&'static str>| {
            let mut h = HeaderMap::new();
            if let Some(x) = xff {
                h.insert("x-forwarded-for", HeaderValue::from_static(x));
            }
            client_ip(peer.parse().unwrap(), &h, &cfg).to_string()
        };
        assert_eq!(ip("10.0.0.1", Some("6.6.6.6, 203.0.113.9, 10.0.0.2")), "203.0.113.9");
        assert_eq!(ip("198.51.100.1", Some("203.0.113.9")), "198.51.100.1"); // not a proxy: its claim is ignored
        assert_eq!(ip("10.0.0.1", Some("10.0.0.3, 10.0.0.2")), "10.0.0.3");
        assert_eq!(ip("10.0.0.1", Some("nonsense")), "10.0.0.1");
        assert_eq!(ip("::ffff:10.0.0.1", Some("203.0.113.9")), "203.0.113.9");
    }
}
